package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/scripts/ci/internal/coverprofile"
	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

const fakeDiff = `diff --git a/oidc/a.go b/oidc/a.go
index 1..2 100644
--- a/oidc/a.go
+++ b/oidc/a.go
@@ -3,0 +4,2 @@ func x() {
+a
+b
@@ -20 +22 @@ func y() {
-old
+new
@@ -30,2 +31,0 @@ func z() {
-gone
-gone
diff --git a/core/app.go b/core/app.go
--- a/core/app.go
+++ b/core/app.go
@@ -1 +1 @@
-x
+y
diff --git a/migrations/1_x.go b/migrations/1_x.go
--- a/migrations/1_x.go
+++ b/migrations/1_x.go
@@ -1 +1 @@
-x
+y
diff --git a/oidc/a_test.go b/oidc/a_test.go
--- a/oidc/a_test.go
+++ b/oidc/a_test.go
@@ -1 +1 @@
-x
+y
diff --git a/oidc/deleted.go b/oidc/deleted.go
--- a/oidc/deleted.go
+++ /dev/null
@@ -1,5 +0,0 @@
-x
`

const pfx = "github.com/doodlemania2/claviger/"

// oidc/a.go: block 1-3 (2 stmts, covered), 4-6 (3 stmts, covered; touched by
// lines 4-5), 22-24 (4 stmts, NOT covered; touched by line 22), 40-45
// (9 stmts, uncovered, untouched). core/app.go is touched but upstream-owned
// and eligible only by path rules, so it is counted when profiled.
const fakeProfile = "mode: set\n" +
	pfx + "oidc/a.go:1.1,3.2 2 1\n" +
	pfx + "oidc/a.go:4.1,6.2 3 1\n" +
	pfx + "oidc/a.go:22.1,24.2 4 0\n" +
	pfx + "oidc/a.go:40.1,45.2 9 0\n" +
	pfx + "migrations/1_x.go:1.1,9.2 50 0\n" +
	pfx + "oidc/a_test.go:1.1,2.2 7 0\n"

func TestParseDiff(t *testing.T) {
	got := ParseDiff(fakeDiff)
	if r := got["oidc/a.go"]; len(r) != 2 || r[0] != (Range{4, 5}) || r[1] != (Range{22, 22}) {
		t.Fatalf("oidc/a.go = %v", r)
	}
	if _, ok := got["oidc/deleted.go"]; ok {
		t.Error("deleted file has ranges")
	}
	if r := got["core/app.go"]; len(r) != 1 || r[0] != (Range{1, 1}) {
		t.Fatalf("core/app.go = %v", r)
	}
}

func TestEligible(t *testing.T) {
	for p, want := range map[string]bool{
		"oidc/a.go": true, "oidc/a_test.go": false, "migrations/1_x.go": false,
		"scripts/ci/x.go": false, "e2e/a.go": false, "ui/a.go": false, "tests/a.go": false,
		"examples/a.go": false, "README.md": false, "core/migrations_helper.go": true,
	} {
		if Eligible(p) != want {
			t.Errorf("Eligible(%q) != %v", p, want)
		}
	}
}

func TestAnalyzeChangedLineMath(t *testing.T) {
	b, err := coverprofile.Parse(strings.NewReader(fakeProfile))
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(coverprofile.Merge(b), ParseDiff(fakeDiff))
	// changed blocks: 4-6 (3, covered) and 22-24 (4, uncovered); migrations, tests and
	// untouched blocks are ignored
	if r.Total != 7 || r.Covered != 3 {
		t.Fatalf("total=%d covered=%d", r.Total, r.Covered)
	}
	if len(r.Uncovered) != 1 || r.Uncovered[0] != "oidc/a.go:22-24" {
		t.Fatalf("uncovered = %v", r.Uncovered)
	}
	if len(r.NoBlocks) != 1 || r.NoBlocks[0] != "core/app.go" {
		t.Fatalf("noblocks = %v", r.NoBlocks)
	}
	if p := r.Pct(); p < 42.8 || p > 42.9 {
		t.Fatalf("pct = %v", p)
	}
}

func TestSkipReason(t *testing.T) {
	if SkipReason([]string{"sync/"}, "sync/v0.43.0") == "" {
		t.Error("sync branch not skipped")
	}
	if SkipReason([]string{"sync/"}, "", "feat/x") != "" {
		t.Error("feature branch skipped")
	}
	if SkipReason(nil, "sync/v1") != "" {
		t.Error("skipped without prefixes")
	}
}

func TestUnregistered(t *testing.T) {
	o := &owned.File{Packages: []string{"oidc"}, Files: []string{"core/x.go"}}
	added := []string{"oidc/new.go", "core/x.go", "core/new.go", "core/new_test.go", "scripts/ci/t.go", "oidc/sub/z.go", "docs/a.md"}
	got := Unregistered(added, o)
	if strings.Join(got, ",") != "core/new.go,oidc/sub/z.go" {
		t.Fatalf("got %v", got)
	}
}

// fixture builds an Env around a fake diff and a profile written to a temp dir.
type fixture struct {
	args []string
	env  Env
}

func newFixture(t *testing.T, added, diff, profile string, ownedJSON string) fixture {
	t.Helper()
	dir := t.TempDir()
	prof := filepath.Join(dir, "a.out")
	own := filepath.Join(dir, "owned.json")
	if err := os.WriteFile(prof, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, []byte(ownedJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) (string, error) {
		switch {
		case args[0] == "rev-parse":
			return "feat/thing\n", nil
		case args[0] == "diff" && args[1] == "--diff-filter=A":
			return added, nil
		case args[0] == "diff" && args[1] == "-U0":
			return diff, nil
		}
		return "", errors.New("unexpected git " + strings.Join(args, " "))
	}
	return fixture{
		args: []string{"-base", "origin/master", "-profile", prof, "-owned", own},
		env:  Env{Git: git, Getenv: func(string) string { return "" }},
	}
}

const ownedJSON = `{"upstream":"v0.43.0","packages":["oidc"],"files":[]}`

func (f fixture) run(extra ...string) (int, string, string) {
	var out, errb bytes.Buffer
	c := run(append(append([]string{}, f.args...), extra...), &out, &errb, f.env)
	return c, out.String(), errb.String()
}

func TestRunRedBelowMinimum(t *testing.T) {
	f := newFixture(t, "", fakeDiff, fakeProfile, ownedJSON)
	c, out, errs := f.run()
	if c != 1 || !strings.Contains(out, "3/7") || !strings.Contains(errs, "oidc/a.go:22-24") {
		t.Fatalf("code=%d out=%s err=%s", c, out, errs)
	}
}

func TestRunGreenWhenMinimumLowered(t *testing.T) {
	f := newFixture(t, "", fakeDiff, fakeProfile, ownedJSON)
	if c, out, errs := f.run("-min", "42"); c != 0 {
		t.Fatalf("code=%d out=%s err=%s", c, out, errs)
	}
}

func TestRunGreenWhenAllCovered(t *testing.T) {
	prof := strings.Replace(fakeProfile, "22.1,24.2 4 0", "22.1,24.2 4 1", 1)
	f := newFixture(t, "", fakeDiff, prof, ownedJSON)
	if c, out, errs := f.run(); c != 0 || !strings.Contains(out, "7/7") {
		t.Fatalf("code=%d out=%s err=%s", c, out, errs)
	}
}

func TestRunNothingChangedPasses(t *testing.T) {
	f := newFixture(t, "", "", fakeProfile, ownedJSON)
	c, out, _ := f.run()
	if c != 0 || !strings.Contains(out, "nothing to cover") {
		t.Fatalf("code=%d out=%s", c, out)
	}
}

func TestRunSyncBranchSkipped(t *testing.T) {
	// would fail on coverage and registration, but the branch is a sync branch
	f := newFixture(t, "core/brand_new.go\n", fakeDiff, fakeProfile, ownedJSON)
	f.env.Getenv = func(k string) string {
		if k == "GITHUB_HEAD_REF" {
			return "sync/v0.44.0"
		}
		return ""
	}
	c, out, _ := f.run("-skip-branch-prefix", "sync/")
	if c != 0 || !strings.Contains(out, "skipped") || !strings.Contains(out, "sync/") {
		t.Fatalf("code=%d out=%s", c, out)
	}
	// same inputs on a normal branch are red
	f.env.Getenv = func(string) string { return "" }
	if c, _, _ := f.run("-skip-branch-prefix", "sync/"); c != 1 {
		t.Fatalf("normal branch code=%d, want 1", c)
	}
}

func TestRunSyncSkipUsesCurrentBranchWhenNoHeadRef(t *testing.T) {
	f := newFixture(t, "", fakeDiff, fakeProfile, ownedJSON)
	inner := f.env.Git
	f.env.Git = func(args ...string) (string, error) {
		if args[0] == "rev-parse" {
			return "sync/v0.44.0\n", nil
		}
		return inner(args...)
	}
	if c, out, _ := f.run("-skip-branch-prefix", "sync/"); c != 0 || !strings.Contains(out, "skipped") {
		t.Fatalf("code=%d out=%s", c, out)
	}
}

func TestRunUnregisteredNewFileFails(t *testing.T) {
	covered := strings.Replace(fakeProfile, "22.1,24.2 4 0", "22.1,24.2 4 1", 1)
	f := newFixture(t, "core/brand_new.go\noidc/fine.go\ncore/brand_new_test.go\n", fakeDiff, covered, ownedJSON)
	c, _, errs := f.run()
	if c != 1 || !strings.Contains(errs, "core/brand_new.go") || !strings.Contains(errs, "ownedpaths --upstream v0.43.0 --write") {
		t.Fatalf("code=%d err=%s", c, errs)
	}
	if strings.Contains(errs, "oidc/fine.go") || strings.Contains(errs, "_test.go") {
		t.Fatalf("flagged files that are fine: %s", errs)
	}
	// registering the file turns it green
	reg := `{"upstream":"v0.43.0","packages":["oidc"],"files":["core/brand_new.go"]}`
	f = newFixture(t, "core/brand_new.go\n", fakeDiff, covered, reg)
	if c, _, errs := f.run(); c != 0 {
		t.Fatalf("code=%d err=%s", c, errs)
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run(nil, &out, &errb, Env{}); c != 2 {
		t.Fatalf("code %d", c)
	}
}

func TestGitArgsDisableRenameDetection(t *testing.T) {
	for name, args := range map[string][]string{
		"added": addedArgs("origin/master...HEAD"),
		"diff":  diffArgs("origin/master...HEAD"),
	} {
		found := false
		for _, a := range args {
			if a == "--no-renames" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s args lack --no-renames: %v", name, args)
		}
		if args[len(args)-1] != "origin/master...HEAD" {
			t.Errorf("%s args must end with the range: %v", name, args)
		}
	}
	if addedArgs("r")[1] != "--diff-filter=A" || diffArgs("r")[1] != "-U0" {
		t.Error("fixture-visible argument positions changed")
	}
}

func TestHasBuildConstraint(t *testing.T) {
	for src, want := range map[string]bool{
		"//go:build kms_aws\n\npackage keys\n":        true,
		"// Copyright\n// +build foo\npackage keys\n": true,
		"package keys\n\n//go:build later\n":          false,
		"// comment about //go:build\npackage keys\n": false,
		"package keys\n": false,
	} {
		if got := HasBuildConstraint([]byte(src)); got != want {
			t.Errorf("HasBuildConstraint(%q) = %v, want %v", src, got, want)
		}
	}
}

func TestAddsStatements(t *testing.T) {
	src := []byte("package p\n\ntype T struct{}\n\nfunc f() {\n\tg()\n}\n\nfunc empty() {\n}\n")
	if !AddsStatements(src, []Range{{6, 6}}) {
		t.Error("line in function body not detected")
	}
	if AddsStatements(src, []Range{{3, 3}}) {
		t.Error("type declaration counted as statements")
	}
	if AddsStatements(src, []Range{{9, 10}}) {
		t.Error("empty function counted as statements")
	}
	if !AddsStatements([]byte("not go"), []Range{{1, 1}}) {
		t.Error("unparsable file must be assumed to add statements")
	}
}

func TestRunFailsOnOwnedChangedFileWithoutBlocks(t *testing.T) {
	diff := "diff --git a/oidc/nb.go b/oidc/nb.go\n--- a/oidc/nb.go\n+++ b/oidc/nb.go\n@@ -1,0 +4,1 @@\n+\tg()\n"
	files := map[string]string{
		"oidc/nb.go":   "package oidc\n\nfunc f() {\n\tg()\n}\n\nfunc h() {\n\tg()\n}\n",
		"oidc/tag.go":  "//go:build kms_aws\n\npackage oidc\n\nfunc f() {\n\tg()\n}\n",
		"oidc/type.go": "package oidc\n\ntype T struct{}\n",
	}
	run1 := func(path, content string) (int, string, string) {
		d := strings.ReplaceAll(diff, "oidc/nb.go", path)
		f := newFixture(t, "", d, fakeProfile, ownedJSON)
		f.env.ReadFile = func(string) ([]byte, error) { return []byte(content), nil }
		return f.run("-min", "0")
	}
	c, _, errs := run1("oidc/nb.go", files["oidc/nb.go"])
	if c != 1 || !strings.Contains(errs, "oidc/nb.go is owned and adds statements") {
		t.Fatalf("code=%d err=%s", c, errs)
	}
	if c, out, errs := run1("oidc/tag.go", files["oidc/tag.go"]); c != 0 || !strings.Contains(out, "note: oidc/tag.go") {
		t.Fatalf("build-tagged: code=%d out=%s err=%s", c, out, errs)
	}
	// line 4 of a file with only a type declaration: no statements, so a note
	if c, _, errs := run1("oidc/type.go", files["oidc/type.go"]); c != 0 {
		t.Fatalf("type-only: code=%d err=%s", c, errs)
	}
}

// One changed line, measured by its own package's tests (own.out) and by the
// tests of apis (web.out, a -coverpkg profile).
func TestRunCountsAnyTestButNeverAnUntestedLine(t *testing.T) {
	const diff = "diff --git a/oidc/a.go b/oidc/a.go\n--- a/oidc/a.go\n+++ b/oidc/a.go\n@@ -7 +7 @@\n-x\n+y\n"
	const line = pfx + "oidc/a.go:7.1,7.9 1 "
	for name, c := range map[string]struct {
		own, web, code int
		all, direct    string
	}{
		"no test runs it":             {0, 0, 1, "0/1 changed", "0/1 of them"},
		"only another package's test": {0, 3, 0, "1/1 changed", "0/1 of them"},
		"only its own test":           {2, 0, 0, "1/1 changed", "1/1 of them"},
		"both: the block counts once": {2, 3, 0, "1/1 changed", "1/1 of them"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "", diff, fmt.Sprintf("mode: atomic\n%s%d\n", line, c.own), ownedJSON)
			web := filepath.Join(t.TempDir(), "web.out")
			if err := os.WriteFile(web, []byte(fmt.Sprintf("mode: atomic\n%s%d\n", line, c.web)), 0o644); err != nil {
				t.Fatal(err)
			}
			code, out, errs := f.run("-profile", "apis@"+web)
			if code != c.code || !strings.Contains(out, c.all) || !strings.Contains(out, c.direct) {
				t.Fatalf("code=%d want %d\nout=%s\nerr=%s", code, c.code, out, errs)
			}
			if code == 1 && !strings.Contains(errs, "oidc/a.go:7-7") {
				t.Fatalf("the untested line is not named: %s", errs)
			}
		})
	}
}
