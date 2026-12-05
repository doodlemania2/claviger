package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// longFunc returns a function whose body spans exactly n lines, braces
// included.
func longFunc(name string, n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "func %s() {\n", name)
	for i := 0; i < n-2; i++ {
		b.WriteString("\t_ = 1\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// branchy returns a function with complexity 1+n (n if statements).
func branchy(name string, n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "func %s(x int) {\n", name)
	for i := 0; i < n; i++ {
		b.WriteString("\tif x == 1 {\n\t\tx++\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func analyze(t *testing.T, body string) []Entry {
	t.Helper()
	es, err := Analyze("p/a.go", []byte("package p\n\n"+body))
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func find(es []Entry, kind, fn string) *Entry {
	for i := range es {
		if es[i].Kind == kind && es[i].Func == fn {
			return &es[i]
		}
	}
	return nil
}

func TestFunlenBoundary(t *testing.T) {
	if es := analyze(t, longFunc("ok", 80)); len(es) != 0 {
		t.Fatalf("80 lines is within the cap: %+v", es)
	}
	es := analyze(t, longFunc("big", 81))
	if e := find(es, KindFunlen, "big"); e == nil || e.Value != 81 {
		t.Fatalf("got %+v", es)
	}
}

func TestCycloBoundary(t *testing.T) {
	if es := analyze(t, branchy("ok", 9)); len(es) != 0 { // complexity 10
		t.Fatalf("complexity 10 is within the cap: %+v", es)
	}
	es := analyze(t, branchy("hairy", 10)) // complexity 11
	if e := find(es, KindCyclo, "hairy"); e == nil || e.Value != 11 {
		t.Fatalf("got %+v", es)
	}
}

func TestCycloCountsEveryConstruct(t *testing.T) {
	src := `package p
func f(a, b int, ch chan int) {
	if a > 0 && b > 0 || a < 0 { // if, &&, ||  => +3
	}
	for i := 0; i < 1; i++ { // +1
	}
	for range ch { // +1
	}
	switch a {
	case 1, 2: // +1
	case 3: // +1
	default: // +0
	}
	select {
	case <-ch: // +1
	default: // +0
	}
	func() { if a > 0 {} }() // closure counts: +1
}
`
	// Complexity = 1 + 3 + 1 + 1 + 2 + 1 + 1 = 10, which is not an offender.
	es0, err := Analyze("p/a.go", []byte(src))
	if err != nil || len(es0) != 0 {
		t.Fatalf("expected exactly 10, got %+v %v", es0, err)
	}
	// One more branch tips it over, proving the count was exactly 10.
	src2 := strings.Replace(src, "func() { if a > 0 {} }()", "func() { if a > 0 {}; if b > 0 {} }()", 1)
	es, _ := Analyze("p/a.go", []byte(src2))
	if e := find(es, KindCyclo, "f"); e == nil || e.Value != 11 {
		t.Fatalf("got %+v", es)
	}
}

func TestFilelen(t *testing.T) {
	ok := "package p\n" + strings.Repeat("var _ = 1\n", 499) // 500 lines
	if es, _ := Analyze("p/a.go", []byte(ok)); len(es) != 0 {
		t.Fatalf("500 lines is within the cap: %+v", es)
	}
	big := "package p\n" + strings.Repeat("var _ = 1\n", 500) // 501 lines
	es, _ := Analyze("p/a.go", []byte(big))
	if e := find(es, KindFilelen, ""); e == nil || e.Value != 501 {
		t.Fatalf("got %+v", es)
	}
}

func TestMethodAndDuplicateNames(t *testing.T) {
	src := "type T struct{}\n" +
		strings.Replace(longFunc("m", 90), "func m()", "func (t *T) m()", 1) +
		strings.Replace(longFunc("m", 90), "func m()", "func (t T) other()", 1) +
		longFunc("init", 90) + longFunc("init", 90)
	es := analyze(t, src)
	for _, want := range []string{"T.m", "T.other", "init", "init#2"} {
		if find(es, KindFunlen, want) == nil {
			t.Errorf("missing %s in %+v", want, es)
		}
	}
}

func TestOwnedGoFilesSkipsTestsAndSubdirs(t *testing.T) {
	root := t.TempDir()
	w := func(p string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte("package p\n"), 0o644)
	}
	w("own/a.go")
	w("own/a_test.go")
	w("own/sub/b.go")
	w("shared/c.go")
	w("shared/d.go")
	got, err := OwnedGoFiles(root, &Owned{Packages: []string{"own"}, Files: []string{"shared/c.go", "shared/x_test.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "own/a.go shared/c.go" {
		t.Fatalf("got %v", got)
	}
}

func gf(es ...Entry) *Grandfather { return &Grandfather{Entries: es} }

func TestCheckGrandfatherSemantics(t *testing.T) {
	a := Entry{"p/a.go", "big", KindFunlen, 90}

	// Grandfathered offender, same value: green.
	if p, _ := Check([]Entry{a}, gf(a)); len(p) != 0 {
		t.Fatalf("grandfathered should pass: %v", p)
	}
	// New offender: red.
	b := Entry{"p/b.go", "new", KindCyclo, 12}
	if p, _ := Check([]Entry{a, b}, gf(a)); len(p) != 1 || !strings.Contains(p[0], "new offender") {
		t.Fatalf("got %v", p)
	}
	// Same function offends under a different kind: new offender.
	c := Entry{"p/a.go", "big", KindCyclo, 11}
	if p, _ := Check([]Entry{a, c}, gf(a)); len(p) != 1 {
		t.Fatalf("got %v", p)
	}
	// Grew: red.
	grown := a
	grown.Value = 91
	if p, _ := Check([]Entry{grown}, gf(a)); len(p) != 1 || !strings.Contains(p[0], "grew") {
		t.Fatalf("got %v", p)
	}
	// Shrunk but still offending: green, with a note.
	shrunk := a
	shrunk.Value = 85
	if p, n := Check([]Entry{shrunk}, gf(a)); len(p) != 0 || len(n) != 1 {
		t.Fatalf("got %v %v", p, n)
	}
	// No longer offends: the entry is stale and must be removed.
	p, _ := Check(nil, gf(a))
	if len(p) != 1 || !strings.Contains(p[0], "stale entry") || !strings.Contains(p[0], "remove it") {
		t.Fatalf("got %v", p)
	}
}

func writeTree(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	os.MkdirAll(filepath.Join(root, "own"), 0o755)
	os.WriteFile(filepath.Join(root, "own/a.go"), []byte("package own\n\n"+longFunc("big", 90)), 0o644)
	os.WriteFile(filepath.Join(root, "owned.json"), []byte(`{"packages":["own"],"files":[]}`), 0o644)
	return root
}

func runIn(root string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	args = append([]string{"-root", root,
		"-owned", filepath.Join(root, "owned.json"),
		"-grandfather", filepath.Join(root, "gf.json")}, args...)
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunBootstrapThenCheckThenRegressions(t *testing.T) {
	root := writeTree(t)

	// No grandfather file yet: the offender is reported as a usage error.
	if code, _, _ := runIn(root); code != 2 {
		t.Fatalf("missing grandfather file: %d", code)
	}

	// Bootstrap writes the file.
	code, out, errs := runIn(root, "-bootstrap")
	if code != 0 || !strings.Contains(out, "funlen=1 cyclo=0 filelen=0") {
		t.Fatalf("bootstrap: %d %s %s", code, out, errs)
	}
	data, _ := os.ReadFile(filepath.Join(root, "gf.json"))
	if !strings.Contains(string(data), `"func": "big"`) || !strings.Contains(string(data), `"value": 90`) {
		t.Fatalf("file: %s", data)
	}

	// Bootstrap refuses to run twice, and leaves the file alone.
	code, _, errs = runIn(root, "-bootstrap")
	if code != 2 || !strings.Contains(errs, "refusing to overwrite") {
		t.Fatalf("second bootstrap: %d %s", code, errs)
	}
	after, _ := os.ReadFile(filepath.Join(root, "gf.json"))
	if !bytes.Equal(data, after) {
		t.Fatal("bootstrap modified an existing file")
	}

	// Unchanged tree: green.
	if code, _, errs := runIn(root); code != 0 {
		t.Fatalf("green expected: %d %s", code, errs)
	}

	// Grow the grandfathered function: red.
	os.WriteFile(filepath.Join(root, "own/a.go"), []byte("package own\n\n"+longFunc("big", 95)), 0o644)
	if code, _, errs := runIn(root); code != 1 || !strings.Contains(errs, "grew") {
		t.Fatalf("grown: %d %s", code, errs)
	}

	// Add a new offender next to it: red.
	os.WriteFile(filepath.Join(root, "own/a.go"), []byte("package own\n\n"+longFunc("big", 90)+branchy("hairy", 12)), 0o644)
	if code, _, errs := runIn(root); code != 1 || !strings.Contains(errs, "new offender") {
		t.Fatalf("new offender: %d %s", code, errs)
	}

	// Fix the offender but leave the entry: red until it is removed.
	os.WriteFile(filepath.Join(root, "own/a.go"), []byte("package own\n\n"+longFunc("big", 20)), 0o644)
	if code, _, errs := runIn(root); code != 1 || !strings.Contains(errs, "stale entry") {
		t.Fatalf("stale: %d %s", code, errs)
	}
	os.WriteFile(filepath.Join(root, "gf.json"), []byte(`{"entries":[]}`), 0o644)
	if code, _, errs := runIn(root); code != 0 {
		t.Fatalf("empty list on clean tree: %d %s", code, errs)
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestMalformedGrandfatherRejected(t *testing.T) {
	root := writeTree(t)
	os.WriteFile(filepath.Join(root, "gf.json"), []byte(`{"entries":[{"file":"p/a.go","func":"f","kind":"bogus","value":3}]}`), 0o644)
	if code, _, _ := runIn(root); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestRunFailsOnOwnedFileThatIsGone(t *testing.T) {
	root := writeTree(t)
	if code, _, errs := runIn(root, "-bootstrap"); code != 0 {
		t.Fatalf("bootstrap: %d %s", code, errs)
	}
	os.WriteFile(filepath.Join(root, "owned.json"), []byte(`{"packages":["own"],"files":["own/ghost.go"]}`), 0o644)
	code, _, errs := runIn(root)
	if code != 1 || !strings.Contains(errs, "stale entry: own/ghost.go") || !strings.Contains(errs, "regenerate owned-paths.json") {
		t.Fatalf("gone file: %d %s", code, errs)
	}
}
