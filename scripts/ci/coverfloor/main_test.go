package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/scripts/ci/internal/coverprofile"
	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

var testOwned = &owned.File{
	Packages: []string{"oidc", "tools/qr"},
	Files:    []string{"core/field_sealed.go"},
}

func blocks(t *testing.T, s string) []coverprofile.Block {
	t.Helper()
	b, err := coverprofile.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const pfx = "github.com/doodlemania2/claviger/"

// oidc: 8 of 10 stmts (80%); qr: 1 of 4 (25%); core owned: 5 of 5; core/app.go is upstream.
var profile = "mode: set\n" +
	pfx + "oidc/a.go:1.1,2.2 8 1\n" +
	pfx + "oidc/b.go:1.1,2.2 2 0\n" +
	pfx + "tools/qr/q.go:1.1,2.2 1 1\n" +
	pfx + "tools/qr/q.go:5.1,6.2 3 0\n" +
	pfx + "core/field_sealed.go:1.1,2.2 5 1\n" +
	pfx + "core/app.go:1.1,2.2 100 0\n"

func TestGroups(t *testing.T) {
	g := Groups(blocks(t, profile), testOwned)
	want := map[string]Stat{
		"pkg:oidc":     {10, 8},
		"pkg:tools/qr": {4, 1},
		"owned:core":   {5, 5},
		totalGroup:     {19, 14},
	}
	if len(g) != len(want) {
		t.Fatalf("groups = %v", g)
	}
	for k, w := range want {
		if *g[k] != w {
			t.Errorf("%s = %+v, want %+v", k, *g[k], w)
		}
	}
	if p := g["pkg:oidc"].Pct(); p != 80 {
		t.Errorf("pct = %v", p)
	}
}

func TestGroupsMergedProfilesTakeMax(t *testing.T) {
	a := blocks(t, "mode: set\n"+pfx+"oidc/a.go:1.1,2.2 4 0\n")
	b := blocks(t, "mode: set\n"+pfx+"oidc/a.go:1.1,2.2 4 7\n")
	g := Groups(coverprofile.Merge(a, b), testOwned)
	if g["pkg:oidc"].Pct() != 100 {
		t.Fatalf("got %+v", *g["pkg:oidc"])
	}
}

func row(rows []Row, g string) Row {
	for _, r := range rows {
		if r.Group == g {
			return r
		}
	}
	return Row{Group: "NOT FOUND"}
}

func TestEvaluateGreenBelowAndReportOnly(t *testing.T) {
	stats := Groups(blocks(t, profile), testOwned)
	f := &Floors{Floors: map[string]int{"pkg:oidc": 78, "pkg:tools/qr": 50}}
	rows := Evaluate(stats, f)
	if r := row(rows, "pkg:oidc"); r.Fail || r.Status != "ok" {
		t.Errorf("oidc = %+v", r)
	}
	if r := row(rows, "pkg:tools/qr"); !r.Fail || r.Status != "FAIL" { // 25% < 50
		t.Errorf("qr = %+v", r)
	}
	r := row(rows, "owned:core") // no floor: report-only, proposes 100-2
	if r.Fail || !strings.HasPrefix(r.Status, "REPORT-ONLY") || r.Proposed != 98 {
		t.Errorf("core = %+v", r)
	}
	if rows[0].Group != totalGroup {
		t.Errorf("total not first: %v", rows[0].Group)
	}
}

func TestEvaluateExactFloorPasses(t *testing.T) {
	stats := Groups(blocks(t, profile), testOwned)
	rows := Evaluate(stats, &Floors{Floors: map[string]int{"pkg:oidc": 80}})
	if row(rows, "pkg:oidc").Fail {
		t.Fatal("measured == floor must pass")
	}
}

func TestEvaluateMissingGroupFailsButZeroStatementsWarns(t *testing.T) {
	stats := Groups(blocks(t, profile), testOwned)
	rows := Evaluate(stats, &Floors{Floors: map[string]int{"pkg:sso": 35}})
	if r := row(rows, "pkg:sso"); !r.Fail || !strings.Contains(r.Status, "not in profiles") {
		t.Errorf("sso = %+v", r)
	}
	stats["pkg:empty"] = &Stat{}
	rows = Evaluate(stats, &Floors{Floors: map[string]int{"pkg:empty": 10}})
	if r := row(rows, "pkg:empty"); r.Fail || !strings.HasPrefix(r.Status, "WARN") {
		t.Errorf("empty = %+v", r)
	}
}

func TestRaiseAddsRaisesAndNeverLowers(t *testing.T) {
	stats := Groups(blocks(t, profile), testOwned)
	f := &Floors{Floors: map[string]int{
		"pkg:oidc":     50, // measured 80 -> 78: raised
		"pkg:tools/qr": 90, // measured 25 -> 23: stays 90
	}}
	changes := Raise(f, stats)
	if f.Floors["pkg:oidc"] != 78 {
		t.Errorf("oidc = %d", f.Floors["pkg:oidc"])
	}
	if f.Floors["pkg:tools/qr"] != 90 {
		t.Errorf("qr was lowered to %d", f.Floors["pkg:tools/qr"])
	}
	if f.Floors["owned:core"] != 98 {
		t.Errorf("core = %d", f.Floors["owned:core"])
	}
	if f.Floors[totalGroup] != 71 { // 14/19 = 73.7 -> 73-2
		t.Errorf("total = %d", f.Floors[totalGroup])
	}
	joined := strings.Join(changes, "\n")
	if !strings.Contains(joined, "pkg:oidc: raised floor 50 -> 78") || strings.Contains(joined, "tools/qr") {
		t.Errorf("changes = %s", joined)
	}
}

func TestRaiseSkipsZeroStatementGroupsAndClampsAtZero(t *testing.T) {
	f := &Floors{}
	Raise(f, map[string]*Stat{"pkg:a": {}, "pkg:b": {10, 0}})
	if _, ok := f.Floors["pkg:a"]; ok {
		t.Error("zero statement group got a floor")
	}
	if v, ok := f.Floors["pkg:b"]; !ok || v != 0 {
		t.Errorf("pkg:b = %d,%v", v, ok)
	}
}

func goodFloors() *Floors {
	return &Floors{
		Target: 85,
		Milestones: []Milestone{
			{"2026-12-31", 60}, {"2027-02-28", 75}, {"2027-04-30", 85},
		},
		Floors: map[string]int{"pkg:oidc": 84, "pkg:sso": 35},
	}
}

func TestLoweredGreen(t *testing.T) {
	head := goodFloors()
	head.Floors["pkg:oidc"] = 90
	head.Floors["pkg:new"] = 1
	if p := Lowered(goodFloors(), head); len(p) != 0 {
		t.Fatalf("problems = %v", p)
	}
}

func TestLoweredCatchesDecreaseAndRemoval(t *testing.T) {
	head := goodFloors()
	head.Floors["pkg:oidc"] = 83
	delete(head.Floors, "pkg:sso")
	p := strings.Join(Lowered(goodFloors(), head), "\n")
	if !strings.Contains(p, "pkg:oidc lowered 84 -> 83") || !strings.Contains(p, "pkg:sso removed") {
		t.Fatalf("problems = %s", p)
	}
}

func TestLoweredCatchesBadMilestones(t *testing.T) {
	cases := map[string]func(*Floors){
		"date does not ascend": func(f *Floors) { f.Milestones[1].Date = "2026-12-31" },
		"min 60 does not":      func(f *Floors) { f.Milestones[1].Min = 60 },
		"last milestone min":   func(f *Floors) { f.Milestones[2].Min = 80 },
		"bad date":             func(f *Floors) { f.Milestones[0].Date = "soon" },
		"no milestones":        func(f *Floors) { f.Milestones = nil },
	}
	for want, mutate := range cases {
		head := goodFloors()
		mutate(head)
		p := strings.Join(Lowered(goodFloors(), head), "\n")
		if !strings.Contains(p, want) {
			t.Errorf("%s: problems = %q", want, p)
		}
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func setup(t *testing.T, floorsJSON string) (dir, ownedF, floorsF, prof string) {
	dir = t.TempDir()
	ownedF = writeFile(t, dir, "owned.json", `{"upstream":"v","packages":["oidc","tools/qr"],"files":["core/field_sealed.go"]}`)
	floorsF = writeFile(t, dir, "floors.json", floorsJSON)
	prof = writeFile(t, dir, "a.out", profile)
	return
}

func TestRunCheckRedAndGreen(t *testing.T) {
	_, o, f, p := setup(t, `{"target":85,"milestones":[],"floors":{"pkg:oidc":78,"pkg:tools/qr":50}}`)
	var out, errb bytes.Buffer
	if c := run([]string{"-profile", p, "-owned", o, "-floors", f}, &out, &errb); c != 1 {
		t.Fatalf("code %d, want 1\n%s%s", c, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "pkg:tools/qr") || !strings.Contains(out.String(), "FAIL") {
		t.Errorf("table = %s", out.String())
	}
	out.Reset()
	_, o, f, p = setup(t, `{"target":85,"milestones":[],"floors":{"pkg:oidc":78}}`)
	if c := run([]string{"-profile", p, "-owned", o, "-floors", f}, &out, &errb); c != 0 {
		t.Fatalf("code %d, want 0\n%s", c, out.String())
	}
	if !strings.Contains(out.String(), "REPORT-ONLY (propose floor 23)") {
		t.Errorf("table = %s", out.String())
	}
}

func TestRunWriteThenLowered(t *testing.T) {
	dir, o, f, p := setup(t, `{"target":85,"milestones":[{"date":"2026-12-31","min":85}],"floors":{"pkg:tools/qr":90}}`)
	base := writeFile(t, dir, "base.json", mustRead(t, f))
	var out, errb bytes.Buffer
	if c := run([]string{"-profile", p, "-owned", o, "-floors", f, "--write"}, &out, &errb); c != 0 {
		t.Fatalf("code %d: %s", c, errb.String())
	}
	got := mustRead(t, f)
	if !strings.Contains(got, `"pkg:oidc": 78`) || !strings.Contains(got, `"pkg:tools/qr": 90`) || !strings.HasSuffix(got, "}\n") {
		t.Fatalf("floors = %s", got)
	}
	if c := run([]string{"lowered", "--base", base, "--head", f}, &out, &errb); c != 0 {
		t.Fatalf("lowered code %d: %s", c, errb.String())
	}
	// swap: the written file as base, the old one as head, is a decrease
	if c := run([]string{"lowered", "--base", f, "--head", base}, &out, &errb); c != 1 {
		t.Fatalf("lowered code %d, want 1", c)
	}
}

func TestRunUsageAndMissingProfile(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run(nil, &out, &errb); c != 2 {
		t.Fatalf("code %d", c)
	}
	_, o, f, _ := setup(t, `{"target":85,"milestones":[],"floors":{}}`)
	if c := run([]string{"-profile", "/nonexistent.out", "-owned", o, "-floors", f}, &out, &errb); c != 2 {
		t.Fatalf("code %d", c)
	}
}

func mustRead(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The floor is held against every test; the package's own share is printed beside it.
func TestRunPrintsOwnTestsBesideMeasured(t *testing.T) {
	dir := t.TempDir()
	o := writeFile(t, dir, "owned.json", `{"upstream":"v","packages":["oidc"],"files":[]}`)
	f := writeFile(t, dir, "floors.json", `{"target":85,"milestones":[],"floors":{"pkg:oidc":90}}`)
	const line = "mode: atomic\ngithub.com/doodlemania2/claviger/oidc/a.go:"
	own := writeFile(t, dir, "own.out", line+"1.1,2.2 1 1\ngithub.com/doodlemania2/claviger/oidc/a.go:3.1,4.2 1 0\n")
	web := writeFile(t, dir, "web.out", line+"3.1,4.2 1 7\n")
	var out, errb bytes.Buffer
	if c := run([]string{"-profile", own, "-profile", "apis@" + web, "-owned", o, "-floors", f}, &out, &errb); c != 0 {
		t.Fatalf("code %d\n%s%s", c, out.String(), errb.String())
	}
	if !regexp.MustCompile(`pkg:oidc +100\.0% +50\.0% +90%`).MatchString(out.String()) {
		t.Fatalf("table = %s", out.String())
	}
	out.Reset()
	if c := run([]string{"-profile", own, "-owned", o, "-floors", f}, &out, &errb); c != 1 {
		t.Fatalf("without the web profile it must be red, got %d\n%s", c, out.String())
	}
}
