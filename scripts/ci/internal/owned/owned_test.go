package owned

import "testing"

func TestCandidate(t *testing.T) {
	for p, want := range map[string]bool{
		"core/a.go": true, "core/a_test.go": false, "scripts/ci/x.go": false,
		"e2e/a.go": false, "ui/embed.go": false, "tests/a.go": false, "examples/b/main.go": false,
		"README.md": false, "main.go": true, "uix/a.go": true,
	} {
		if got := IsCandidate(p); got != want {
			t.Errorf("IsCandidate(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestRegistered(t *testing.T) {
	f := &File{Packages: []string{"oidc"}, Files: []string{"core/x.go"}}
	for p, want := range map[string]bool{
		"oidc/new.go": true, "core/x.go": true, "core/y.go": false, "oidc/sub/z.go": false,
	} {
		if got := f.Registered(p); got != want {
			t.Errorf("Registered(%q) = %v, want %v", p, got, want)
		}
	}
}
