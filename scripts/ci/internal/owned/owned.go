// Package owned describes the code this fork owns (as opposed to code that
// comes from upstream PocketBase) and is shared by the CI gate tools under
// scripts/ci.
package owned

import (
	"encoding/json"
	"os"
	"path"
	"strings"
)

// excludedTop are top-level directories that never count as owned code.
var excludedTop = []string{"scripts", "e2e", "ui", "tests", "examples"}

// File is the content of .github/owned-paths.json.
type File struct {
	Upstream string   `json:"upstream"`
	Packages []string `json:"packages"`
	Files    []string `json:"files"`
}

// Excluded reports whether p (slash separated, repo relative) lives under a
// directory that is never part of the owned-code set.
func Excluded(p string) bool {
	for _, d := range excludedTop {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// IsTest reports whether p is a Go test file.
func IsTest(p string) bool { return strings.HasSuffix(p, "_test.go") }

// IsCandidate reports whether p is a non-test .go file outside the excluded
// directories.
func IsCandidate(p string) bool {
	return strings.HasSuffix(p, ".go") && !IsTest(p) && !Excluded(p)
}

// Load reads and decodes an owned-paths file.
func Load(name string) (*File, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	f := &File{}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, err
	}
	return f, nil
}

// PackageSet returns the owned package dirs as a set.
func (f *File) PackageSet() map[string]bool {
	m := make(map[string]bool, len(f.Packages))
	for _, p := range f.Packages {
		m[p] = true
	}
	return m
}

// FileSet returns the individually owned files as a set.
func (f *File) FileSet() map[string]bool {
	m := make(map[string]bool, len(f.Files))
	for _, p := range f.Files {
		m[p] = true
	}
	return m
}

// Registered reports whether the file p is covered by this set: listed in
// Files, or sitting directly in an owned package directory.
func (f *File) Registered(p string) bool {
	if f.FileSet()[p] {
		return true
	}
	return f.PackageSet()[path.Dir(p)]
}
