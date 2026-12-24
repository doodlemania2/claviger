// Command changedlines fails a change when too few of the statements it
// touches are covered by tests.
//
//	go run ./scripts/ci/changedlines -base <git ref> -profile a.out [-profile b.out] [-min 85] [-skip-branch-prefix sync/]
//
// Changed lines come from `git diff -U0 <base>...HEAD`. A statement block
// counts as changed when it overlaps a changed line; it is covered when its
// merged count is above zero, whichever package's test ran it; "apis@a.out"
// names the package whose tests wrote a -coverpkg profile, so the share covered
// by a package's own tests is printed too. Only non-test .go files outside scripts/, e2e/,
// ui/, tests/ and examples/ are counted, and so is nothing under migrations/:
// those files are generated schema steps, so measuring them would only reward
// tests written to touch generated code.
//
// The tool also fails when the diff adds a non-test .go file that is neither
// listed in .github/owned-paths.json nor inside an owned package directory:
// new fork files must be registered with `ownedpaths --write`.
//
// A changed owned file that adds statements but has no blocks in any profile
// fails too (its tests never ran, or the profile is wrong), except files that
// carry a //go:build constraint: build-tagged files may be absent from the
// profile.
//
// Branches whose name starts with a -skip-branch-prefix (for example sync/)
// pass without checks: upstream merges are not ours to cover.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/doodlemania2/claviger/scripts/ci/internal/coverprofile"
	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

const defaultOwned = ".github/owned-paths.json"

// Range is an inclusive line range.
type Range struct{ Start, End int }

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// ParseDiff extracts the added/changed line ranges (new side) per file from
// `git diff -U0` output. Deleted files and pure deletions yield nothing.
func ParseDiff(diff string) map[string][]Range {
	out := map[string][]Range{}
	cur := ""
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimPrefix(line, "+++ ")
			if p == "/dev/null" {
				cur = ""
			} else {
				cur = strings.TrimPrefix(p, "b/")
			}
		case strings.HasPrefix(line, "@@") && cur != "":
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			start, _ := strconv.Atoi(m[1])
			n := 1
			if m[2] != "" {
				n, _ = strconv.Atoi(m[2])
			}
			if n > 0 {
				out[cur] = append(out[cur], Range{start, start + n - 1})
			}
		}
	}
	return out
}

// Eligible reports whether coverage of p counts toward the gate.
func Eligible(p string) bool {
	return owned.IsCandidate(p) && !strings.HasPrefix(p, "migrations/")
}

// Result is the changed-statement tally.
type Result struct {
	Total     int
	Covered   int
	Uncovered []string // file:start-end of changed, uncovered blocks
	NoBlocks  []string // changed eligible files with no blocks in the profiles
}

// Pct is the covered percentage (100 when nothing changed).
func (r Result) Pct() float64 {
	if r.Total == 0 {
		return 100
	}
	return 100 * float64(r.Covered) / float64(r.Total)
}

// Analyze intersects the changed lines with the merged coverage blocks.
func Analyze(blocks []coverprofile.Block, changed map[string][]Range) Result {
	byFile := map[string][]coverprofile.Block{}
	for _, b := range blocks {
		byFile[b.File] = append(byFile[b.File], b)
	}
	var files []string
	for f := range changed {
		if Eligible(f) {
			files = append(files, f)
		}
	}
	sort.Strings(files)

	var r Result
	for _, f := range files {
		if len(byFile[f]) == 0 {
			r.NoBlocks = append(r.NoBlocks, f)
			continue
		}
		for _, b := range byFile[f] {
			if !overlaps(b, changed[f]) {
				continue
			}
			r.Total += b.NumStmt
			if b.Covered() {
				r.Covered += b.NumStmt
			} else {
				r.Uncovered = append(r.Uncovered, fmt.Sprintf("%s:%d-%d", f, b.StartLine, b.EndLine))
			}
		}
	}
	return r
}

func overlaps(b coverprofile.Block, rs []Range) bool {
	for _, r := range rs {
		if b.StartLine <= r.End && r.Start <= b.EndLine {
			return true
		}
	}
	return false
}

// Unregistered returns the added files that must be registered in the
// owned-paths file but are not.
func Unregistered(added []string, o *owned.File) []string {
	var out []string
	for _, p := range added {
		if owned.IsCandidate(p) && !o.Registered(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// SkipReason returns why the checks are skipped for this branch, or "".
func SkipReason(prefixes []string, branches ...string) string {
	for _, b := range branches {
		if b == "" {
			continue
		}
		for _, p := range prefixes {
			if strings.HasPrefix(b, p) {
				return fmt.Sprintf("branch %q starts with %q: upstream merges are not ours to cover", b, p)
			}
		}
	}
	return ""
}

// HasBuildConstraint reports whether the file header (the lines before the
// package clause) carries a //go:build or // +build constraint.
func HasBuildConstraint(src []byte) bool {
	for _, line := range strings.Split(string(src), "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "//go:build"), strings.HasPrefix(l, "// +build"):
			return true
		case strings.HasPrefix(l, "package "):
			return false
		}
	}
	return false
}

// AddsStatements reports whether any of the changed ranges touches the body
// of a function that has statements. A file that does not parse is assumed to.
func AddsStatements(src []byte, rs []Range) bool {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, 0)
	if err != nil {
		return true
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil || len(fd.Body.List) == 0 {
			continue
		}
		b := Range{fset.Position(fd.Body.Lbrace).Line, fset.Position(fd.Body.Rbrace).Line}
		for _, r := range rs {
			if b.Start <= r.End && r.Start <= b.End {
				return true
			}
		}
	}
	return false
}

// Uncounted returns the NoBlocks files that must fail the run: owned, adding
// statements, and not build-tagged. Other NoBlocks files stay notes.
func Uncounted(noBlocks []string, changed map[string][]Range, o *owned.File, read func(string) ([]byte, error)) []string {
	var out []string
	for _, f := range noBlocks {
		if !o.Registered(f) {
			continue
		}
		src, err := read(f)
		if err == nil && (HasBuildConstraint(src) || !AddsStatements(src, changed[f])) {
			continue
		}
		out = append(out, f)
	}
	return out
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Env is what run needs from the outside world; tests replace it.
type Env struct {
	Git    func(args ...string) (string, error)
	Getenv func(string) string
	// ReadFile reads a repo file; nil means os.ReadFile.
	ReadFile func(string) ([]byte, error)
}

func realGit(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func run(args []string, stdout, stderr io.Writer, env Env) int {
	fs := flag.NewFlagSet("changedlines", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "git ref to diff against (required)")
	min := fs.Float64("min", 85, "minimum percent of changed statements covered")
	ownedFile := fs.String("owned", defaultOwned, "owned-paths file")
	var profiles, skips multiFlag
	fs.Var(&profiles, "profile", "coverprofile to read, or <package dir>@<file> for a -coverpkg one (repeatable)")
	fs.Var(&skips, "skip-branch-prefix", "pass when the head branch starts with this (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *base == "" || len(profiles) == 0 {
		fmt.Fprintln(stderr, "usage: changedlines -base <ref> -profile a.out [-profile b.out] [-min 85] [-skip-branch-prefix sync/]")
		return 2
	}

	if len(skips) > 0 {
		head := env.Getenv("GITHUB_HEAD_REF")
		cur := ""
		if head == "" {
			if out, err := env.Git("rev-parse", "--abbrev-ref", "HEAD"); err == nil {
				cur = strings.TrimSpace(out)
			}
		}
		if why := SkipReason(skips, head, cur); why != "" {
			fmt.Fprintln(stdout, "changedlines: skipped, "+why)
			return 0
		}
	}

	rng := *base + "...HEAD"
	failed := false

	// New fork files must be registered.
	addedOut, err := env.Git(addedArgs(rng)...)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	o, err := owned.Load(*ownedFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if bad := Unregistered(strings.Fields(addedOut), o); len(bad) > 0 {
		failed = true
		fmt.Fprintln(stderr, "changedlines: new Go files are not registered as fork-owned:")
		for _, p := range bad {
			fmt.Fprintln(stderr, "  "+p)
		}
		fmt.Fprintf(stderr, "run: go run ./scripts/ci/ownedpaths --upstream %s --write %s\n", orDefault(o.Upstream, "<upstream tag>"), *ownedFile)
	}

	// Coverage of the changed statements.
	diff, err := env.Git(diffArgs(rng)...)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	blocks, own, err := coverprofile.ParseAndMerge(profiles)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	changed := ParseDiff(diff)
	r := Analyze(blocks, changed)
	read := env.ReadFile
	if read == nil {
		read = os.ReadFile
	}
	bad := Uncounted(r.NoBlocks, changed, o, read)
	for _, f := range r.NoBlocks {
		if !contains(bad, f) {
			fmt.Fprintf(stdout, "note: %s changed but has no statements in the profiles\n", f)
		}
	}
	for _, f := range bad {
		failed = true
		fmt.Fprintf(stderr, "changedlines: %s is owned and adds statements but has no coverage blocks in any profile (its tests did not run, or the profile is incomplete)\n", f)
	}
	switch r.Total {
	case 0:
		fmt.Fprintln(stdout, "changedlines: no changed statements in counted files; nothing to cover")
	default:
		fmt.Fprintf(stdout, "changedlines: %d/%d changed statements covered (%.1f%%, minimum %.1f%%)\n", r.Covered, r.Total, r.Pct(), *min)
		d := Analyze(own, changed)
		fmt.Fprintf(stdout, "changedlines: %d/%d of them by their own package's tests (%.1f%%, for information)\n", d.Covered, d.Total, d.Pct())
		if float64(r.Covered)*100 < *min*float64(r.Total) {
			failed = true
			fmt.Fprintln(stderr, "changedlines: below the minimum; uncovered changed blocks:")
			for _, u := range r.Uncovered {
				fmt.Fprintln(stderr, "  "+u)
			}
		}
	}
	if failed {
		return 1
	}
	return 0
}

// addedArgs lists the files a range adds. --no-renames makes git report a
// rename as a delete plus an add, so a renamed owned file must be registered
// under its new path like any other new file.
func addedArgs(rng string) []string {
	return []string{"diff", "--diff-filter=A", "--no-renames", "--name-only", rng}
}

// diffArgs is the per-line diff. --no-renames keeps it consistent with
// addedArgs: a renamed file counts as entirely new, so all its statements are
// measured.
func diffArgs(rng string) []string {
	return []string{"diff", "-U0", "--no-renames", "--no-color", "--no-ext-diff", rng}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, Env{Git: realGit, Getenv: os.Getenv}))
}
