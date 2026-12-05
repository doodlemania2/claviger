package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

var (
	head = []string{
		"core/app.go", "core/app_test.go", "core/field_sealed.go", "core/field_sealed_test.go",
		"oidc/provider.go", "oidc/provider_test.go", "oidc/store.go",
		"tools/keys/keys.go", "tools/hook/hook.go",
		"tools/mixed/a.go", "tools/mixed/b.go",
		"scripts/ci/x/main.go", "e2e/x.go", "ui/embed.go", "tests/app.go", "examples/base/main.go",
		"README.md", "pocketbase.go", "modernc_versions_check.go",
	}
	upstream = []string{
		"core/app.go", "core/app_test.go", "tools/hook/hook.go", "tools/mixed/a.go", "pocketbase.go",
		"ui/embed.go", "tests/app.go", "examples/base/main.go",
	}
)

func TestComputeGroups(t *testing.T) {
	got := Compute("v0.43.0", head, upstream)
	wantPk := []string{"oidc", "tools/keys"}
	wantFiles := []string{"core/field_sealed.go", "modernc_versions_check.go", "tools/mixed/b.go"}
	if strings.Join(got.Packages, ",") != strings.Join(wantPk, ",") {
		t.Fatalf("packages = %v, want %v", got.Packages, wantPk)
	}
	if strings.Join(got.Files, ",") != strings.Join(wantFiles, ",") {
		t.Fatalf("files = %v, want %v", got.Files, wantFiles)
	}
}

func TestComputeExcludesAndSkipsTests(t *testing.T) {
	got := Compute("v", head, upstream)
	for _, p := range append(got.Files, got.Packages...) {
		if owned.Excluded(p) || owned.IsTest(p) {
			t.Fatalf("unexpected %s", p)
		}
	}
}

func TestMarshalShape(t *testing.T) {
	b := Marshal(Compute("v0.43.0", head, upstream))
	if !bytes.HasSuffix(b, []byte("}\n")) || !bytes.HasPrefix(b, []byte("{\n  \"upstream\": \"v0.43.0\",\n  \"packages\": [")) {
		t.Fatalf("bad shape: %s", b)
	}
}

func TestMarshalEmptyListsAreArrays(t *testing.T) {
	b := Marshal(Compute("v", nil, nil))
	if !strings.Contains(string(b), `"packages": []`) || !strings.Contains(string(b), `"files": []`) {
		t.Fatalf("got %s", b)
	}
}

func TestCheckUpToDate(t *testing.T) {
	want := Compute("v0.43.0", head, upstream)
	if p := Check(want, Marshal(want)); len(p) != 0 {
		t.Fatalf("unexpected problems: %v", p)
	}
}

func TestCheckStaleGoesRed(t *testing.T) {
	want := Compute("v0.43.0", head, upstream)
	stale := Compute("v0.43.0", head[:len(head)-1], upstream) // drops modernc_versions_check.go
	p := Check(want, Marshal(stale))
	if len(p) != 1 || !strings.Contains(p[0], "+ files: modernc_versions_check.go") {
		t.Fatalf("problems = %v", p)
	}
	extra := Compute("v0.43.0", head, upstream)
	extra.Files = append(extra.Files, "gone.go")
	p = Check(want, Marshal(extra))
	if len(p) != 1 || !strings.Contains(p[0], "- files: gone.go") {
		t.Fatalf("problems = %v", p)
	}
}

func TestCheckUpstreamAndFormatting(t *testing.T) {
	want := Compute("v0.43.0", head, upstream)
	other := Compute("v0.42.0", head, upstream)
	if p := Check(want, Marshal(other)); len(p) != 1 || !strings.Contains(p[0], "upstream") {
		t.Fatalf("problems = %v", p)
	}
	if p := Check(want, bytes.TrimSpace(Marshal(want))); len(p) != 1 || !strings.Contains(p[0], "formatting") {
		t.Fatalf("problems = %v", p)
	}
	if p := Check(want, []byte("nope")); len(p) != 1 || !strings.Contains(p[0], "not valid JSON") {
		t.Fatalf("problems = %v", p)
	}
}

func TestRunUsage(t *testing.T) {
	var o, e bytes.Buffer
	if c := run([]string{"--check"}, &o, &e); c != 2 {
		t.Fatalf("code %d", c)
	}
	if c := run([]string{"--upstream", "v1"}, &o, &e); c != 2 {
		t.Fatalf("code %d", c)
	}
}
