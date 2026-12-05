// Command shrink fails when an escape list grew: the lists that let owned code
// past a gate may only get smaller.
//
//	go run ./scripts/ci/shrink -kind grandfather|pii|lines -base OLD -head NEW
//
// Kinds:
//
//	grandfather  .github/lint-grandfather.json: the entry count per file must not
//	             grow and no file may be added.
//	pii          .github/pii-allowlist.json: no new entries.
//	lines        .gitleaksignore: no new lines (blank lines and # comments ignored).
//
// OLD is the file at the PR base (git show origin/<base>:<path>). When it does
// not exist the list is being introduced and the check passes, like
// `coverfloor lowered`. Callers skip it for same-repo sync/ branches.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

type grandfather struct {
	Entries []struct {
		File string `json:"file"`
	} `json:"entries"`
}

type pii struct {
	Entries []struct {
		Pattern string `json:"pattern"`
		File    string `json:"file"`
	} `json:"entries"`
}

// GrandfatherGrowth returns the files that gained entries or are new.
func GrandfatherGrowth(base, head []byte) ([]string, error) {
	count := func(b []byte) (map[string]int, error) {
		var g grandfather
		if err := json.Unmarshal(b, &g); err != nil {
			return nil, err
		}
		m := map[string]int{}
		for _, e := range g.Entries {
			m[e.File]++
		}
		return m, nil
	}
	o, err := count(base)
	if err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	n, err := count(head)
	if err != nil {
		return nil, fmt.Errorf("head: %w", err)
	}
	var out []string
	for f, c := range n {
		old, ok := o[f]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("new file %s (%d entries)", f, c))
		case c > old:
			out = append(out, fmt.Sprintf("%s grew from %d to %d entries", f, old, c))
		}
	}
	sort.Strings(out)
	return out, nil
}

// PIIAdditions returns the allowlist entries present in head and not in base.
func PIIAdditions(base, head []byte) ([]string, error) {
	load := func(b []byte) (map[string]int, error) {
		var p pii
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, err
		}
		m := map[string]int{}
		for _, e := range p.Entries {
			m[fmt.Sprintf("%s (file %s)", e.Pattern, e.File)]++
		}
		return m, nil
	}
	o, err := load(base)
	if err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	n, err := load(head)
	if err != nil {
		return nil, fmt.Errorf("head: %w", err)
	}
	var out []string
	for k, c := range n {
		if c > o[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// LineAdditions returns the meaningful lines of head that are not in base.
func LineAdditions(base, head []byte) []string {
	lines := func(b []byte) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			m[l]++
		}
		return m
	}
	o, n := lines(base), lines(head)
	var out []string
	for l, c := range n {
		if c > o[l] {
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("shrink", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("kind", "", "grandfather, pii or lines (required)")
	baseFile := fs.String("base", "", "the list at the PR base (required; may not exist)")
	headFile := fs.String("head", "", "the list in this change (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *kind == "" || *baseFile == "" || *headFile == "" {
		fmt.Fprintln(stderr, "usage: shrink -kind grandfather|pii|lines -base OLD -head NEW")
		return 2
	}
	head, err := os.ReadFile(*headFile)
	if err != nil {
		fmt.Fprintln(stderr, "shrink:", err)
		return 2
	}
	base, err := os.ReadFile(*baseFile)
	if os.IsNotExist(err) {
		fmt.Fprintf(stdout, "shrink: no base %s; the list is being introduced, nothing to compare\n", *baseFile)
		return 0
	} else if err != nil {
		fmt.Fprintln(stderr, "shrink:", err)
		return 2
	}
	var added []string
	switch *kind {
	case "grandfather":
		added, err = GrandfatherGrowth(base, head)
	case "pii":
		added, err = PIIAdditions(base, head)
	case "lines":
		added = LineAdditions(base, head)
	default:
		fmt.Fprintf(stderr, "shrink: unknown kind %q\n", *kind)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "shrink:", err)
		return 2
	}
	if len(added) > 0 {
		fmt.Fprintf(stderr, "shrink: %s may only shrink; this change adds:\n", *headFile)
		for _, a := range added {
			fmt.Fprintln(stderr, "  "+a)
		}
		return 1
	}
	fmt.Fprintf(stdout, "shrink: %s did not grow\n", *headFile)
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
