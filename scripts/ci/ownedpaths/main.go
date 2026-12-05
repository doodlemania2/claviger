// Command ownedpaths computes which Go code this fork owns: non-test .go
// files tracked at HEAD that do not exist in the upstream tag. The result is
// committed as .github/owned-paths.json and read by the other CI gates.
//
//	go run ./scripts/ci/ownedpaths --upstream v0.43.0 --write .github/owned-paths.json
//	go run ./scripts/ci/ownedpaths --upstream v0.43.0 --check
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"

	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

const defaultFile = ".github/owned-paths.json"

// Compute groups the fork-only files. head and upstream are lists of repo
// relative paths (as printed by git ls-tree).
func Compute(upstreamTag string, head, upstream []string) *owned.File {
	up := make(map[string]bool, len(upstream))
	for _, p := range upstream {
		up[p] = true
	}

	forkOnly := map[string][]string{} // dir -> fork-only files
	total := map[string]int{}         // dir -> non-test go files at HEAD
	for _, p := range head {
		if !owned.IsCandidate(p) {
			continue
		}
		d := path.Dir(p)
		total[d]++
		if !up[p] {
			forkOnly[d] = append(forkOnly[d], p)
		}
	}

	out := &owned.File{Upstream: upstreamTag, Packages: []string{}, Files: []string{}}
	for d, fs := range forkOnly {
		if len(fs) == total[d] {
			out.Packages = append(out.Packages, d)
		} else {
			out.Files = append(out.Files, fs...)
		}
	}
	sort.Strings(out.Packages)
	sort.Strings(out.Files)
	return out
}

// Marshal renders f pretty-printed with a trailing newline.
func Marshal(f *owned.File) []byte {
	b, _ := json.MarshalIndent(f, "", "  ")
	return append(b, '\n')
}

// Diff describes how have differs from want, one line per difference.
func Diff(want, have *owned.File) []string {
	var out []string
	if want.Upstream != have.Upstream {
		out = append(out, fmt.Sprintf("~ upstream: %q (file) != %q (expected)", have.Upstream, want.Upstream))
	}
	out = append(out, setDiff("packages", want.Packages, have.Packages)...)
	out = append(out, setDiff("files", want.Files, have.Files)...)
	return out
}

func setDiff(kind string, want, have []string) []string {
	w, h := map[string]bool{}, map[string]bool{}
	for _, s := range want {
		w[s] = true
	}
	for _, s := range have {
		h[s] = true
	}
	var out []string
	for _, s := range want {
		if !h[s] {
			out = append(out, fmt.Sprintf("+ %s: %s (missing from file)", kind, s))
		}
	}
	for _, s := range have {
		if !w[s] {
			out = append(out, fmt.Sprintf("- %s: %s (no longer fork-only)", kind, s))
		}
	}
	return out
}

// Check compares the on-disk bytes with the expected file. It returns the
// problem lines, empty when up to date.
func Check(want *owned.File, onDisk []byte) []string {
	if bytes.Equal(onDisk, Marshal(want)) {
		return nil
	}
	have := &owned.File{}
	if err := json.Unmarshal(onDisk, have); err != nil {
		return []string{"owned-paths file is not valid JSON: " + err.Error()}
	}
	d := Diff(want, have)
	if len(d) == 0 {
		d = []string{"~ formatting differs (not pretty-printed with a trailing newline)"}
	}
	return d
}

func gitLines(args ...string) ([]string, error) {
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ownedpaths", flag.ContinueOnError)
	fs.SetOutput(stderr)
	upstream := fs.String("upstream", "", "upstream tag or ref (required)")
	write := fs.String("write", "", "write the result to this file")
	check := fs.Bool("check", false, "exit 1 when "+defaultFile+" is out of date")
	file := fs.String("file", defaultFile, "file compared by --check")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *upstream == "" || (*write == "") == !*check {
		fmt.Fprintln(stderr, "usage: ownedpaths --upstream <tag> (--write <file> | --check [--file <file>])")
		return 2
	}
	head, err := gitLines("ls-tree", "-r", "--name-only", "HEAD")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	up, err := gitLines("ls-tree", "-r", "--name-only", *upstream)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	want := Compute(*upstream, head, up)
	if *write != "" {
		if err := os.WriteFile(*write, Marshal(want), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		fmt.Fprintf(stdout, "wrote %s: %d packages, %d files\n", *write, len(want.Packages), len(want.Files))
		return 0
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if problems := Check(want, b); len(problems) > 0 {
		fmt.Fprintf(stderr, "%s is out of date; run: go run ./scripts/ci/ownedpaths --upstream %s --write %s\n", *file, *upstream, *file)
		for _, p := range problems {
			fmt.Fprintln(stderr, "  "+p)
		}
		return 1
	}
	fmt.Fprintf(stdout, "%s is up to date (%d packages, %d files)\n", *file, len(want.Packages), len(want.Files))
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
