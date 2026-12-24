package coverprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const profA = `mode: atomic
github.com/doodlemania2/claviger/oidc/a.go:10.2,12.3 2 0
github.com/doodlemania2/claviger/oidc/a.go:14.2,15.3 1 3
github.com/doodlemania2/claviger/core/x.go:1.1,2.2 4 0
`

const profB = `mode: set
github.com/doodlemania2/claviger/oidc/a.go:10.2,12.3 2 5
github.com/doodlemania2/claviger/oidc/a.go:14.2,15.3 1 0
`

func mustParse(t *testing.T, s string) []Block {
	t.Helper()
	b, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseStripsModulePrefix(t *testing.T) {
	b := mustParse(t, profA)
	if len(b) != 3 || b[0].File != "oidc/a.go" || b[0].StartLine != 10 || b[0].EndCol != 3 || b[0].NumStmt != 2 {
		t.Fatalf("got %+v", b)
	}
}

func TestParseMalformed(t *testing.T) {
	for _, s := range []string{"nocolon", "a.go:1.1,2.2 x y"} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("%q should fail", s)
		}
	}
}

func TestMergeTakesMaxCount(t *testing.T) {
	m := Merge(mustParse(t, profA), mustParse(t, profB))
	if len(m) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(m), m)
	}
	var covered int
	for _, b := range m {
		if b.Covered() {
			covered++
		}
	}
	// the first oidc block is covered by B, the second by A, the core block by neither
	if covered != 2 {
		t.Fatalf("covered = %d, want 2", covered)
	}
	if m[0].File != "core/x.go" {
		t.Fatalf("not sorted: %+v", m)
	}
}

func TestParseAndMergeKeepsOwnTestsApart(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.out"), filepath.Join(dir, "b.out")
	for name, content := range map[string]string{a: profA, b: profB} {
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	covered := func(bs []Block) (n int) {
		for _, x := range bs {
			if x.Covered() {
				n++
			}
		}
		return n
	}
	// b.out was written by the tests of core, so what it says of oidc is not oidc's own testing
	all, own, err := ParseAndMerge([]string{a, "core@" + b})
	if err != nil || len(all) != 3 || len(own) != 3 || covered(all) != 2 || covered(own) != 1 {
		t.Fatalf("all=%+v own=%+v err=%v", all, own, err)
	}
	if all, own, _ = ParseAndMerge([]string{a, "oidc@" + b}); covered(all) != 2 || covered(own) != 2 {
		t.Fatalf("a package's own profile counts in both: all=%+v own=%+v", all, own)
	}
	if _, _, err := ParseAndMerge([]string{"core@" + filepath.Join(dir, "none.out")}); err == nil {
		t.Fatal("a missing profile must fail")
	}
}
