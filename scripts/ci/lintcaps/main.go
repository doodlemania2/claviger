// Command lintcaps holds fork-owned code to size and complexity caps, and
// lets the offenders that already exist shrink but never grow.
//
// Usage:
//
//	go run ./scripts/ci/lintcaps -owned .github/owned-paths.json -grandfather .github/lint-grandfather.json
//	go run ./scripts/ci/lintcaps -owned ... -grandfather ... -bootstrap
//
// Caps, on owned non-test files only:
//
//	funlen   a function body longer than 80 lines (from the line of "{" to the
//	         line of "}", both included)
//	cyclo    cyclomatic complexity over 10 (gocyclo rules: 1, plus one for each
//	         if, for, range, case clause other than default, comm clause other
//	         than default, && and ||; closures count toward the enclosing func)
//	filelen  a file over 500 lines
//
// The grandfather file lists today's offenders. The check fails on a new
// offender, on a grandfathered value that grew, and on an entry that no longer
// offends (delete it: the list only shrinks).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	MaxFuncLines = 80
	MaxCyclo     = 10
	MaxFileLines = 500

	KindFunlen  = "funlen"
	KindCyclo   = "cyclo"
	KindFilelen = "filelen"
)

// Entry is one offender, and one line of the grandfather file.
type Entry struct {
	File  string `json:"file"`
	Func  string `json:"func"`
	Kind  string `json:"kind"`
	Value int    `json:"value"`
}

type key struct{ file, fn, kind string }

func (e Entry) key() key { return key{e.File, e.Func, e.Kind} }

func (e Entry) String() string {
	if e.Kind == KindFilelen {
		return fmt.Sprintf("%s [filelen %d > %d]", e.File, e.Value, MaxFileLines)
	}
	limit := MaxFuncLines
	if e.Kind == KindCyclo {
		limit = MaxCyclo
	}
	return fmt.Sprintf("%s %s [%s %d > %d]", e.File, e.Func, e.Kind, e.Value, limit)
}

type Grandfather struct {
	Entries []Entry `json:"entries"`
}

type Owned struct {
	Upstream string   `json:"upstream"`
	Packages []string `json:"packages"`
	Files    []string `json:"files"`
}

// ---- analysis ----

// OwnedGoFiles lists the owned non-test Go files under root. Packages are not
// walked recursively: nested packages are listed on their own.
func OwnedGoFiles(root string, o *Owned) ([]string, error) {
	set := map[string]bool{}
	for _, p := range o.Packages {
		ents, err := os.ReadDir(filepath.Join(root, p))
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if isOwnedGo(e.Name()) && !e.IsDir() {
				set[filepath.ToSlash(filepath.Join(p, e.Name()))] = true
			}
		}
	}
	for _, f := range o.Files {
		if isOwnedGo(filepath.Base(f)) {
			set[filepath.ToSlash(filepath.Clean(f))] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, nil
}

func isOwnedGo(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

// Analyze parses src and returns every offender in it.
func Analyze(file string, src []byte) ([]Entry, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []Entry
	if n := lineCount(src); n > MaxFileLines {
		out = append(out, Entry{file, "", KindFilelen, n})
	}
	seen := map[string]int{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		name := funcName(fd)
		if seen[name]++; seen[name] > 1 {
			name = fmt.Sprintf("%s#%d", name, seen[name])
		}
		lines := fset.Position(fd.Body.Rbrace).Line - fset.Position(fd.Body.Lbrace).Line + 1
		if lines > MaxFuncLines {
			out = append(out, Entry{file, name, KindFunlen, lines})
		}
		if c := Cyclomatic(fd); c > MaxCyclo {
			out = append(out, Entry{file, name, KindCyclo, c})
		}
	}
	return out, nil
}

func lineCount(src []byte) int {
	if len(src) == 0 {
		return 0
	}
	n := strings.Count(string(src), "\n")
	if src[len(src)-1] != '\n' {
		n++
	}
	return n
}

// funcName renders a declaration as "Name" or "Recv.Name".
func funcName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return recvName(fd.Recv.List[0].Type) + "." + fd.Name.Name
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.IndexListExpr:
		return recvName(t.X)
	case *ast.ParenExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	}
	return "?"
}

// Cyclomatic computes the gocyclo complexity of a function declaration.
func Cyclomatic(fd *ast.FuncDecl) int {
	c := 1
	ast.Inspect(fd, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			c++
		case *ast.CaseClause:
			if n.List != nil {
				c++
			}
		case *ast.CommClause:
			if n.Comm != nil {
				c++
			}
		case *ast.BinaryExpr:
			if n.Op == token.LAND || n.Op == token.LOR {
				c++
			}
		}
		return true
	})
	return c
}

// Scan analyzes every owned file under root. missing lists owned files that
// do not exist: a stale owned-paths entry, which the caller must fail on.
func Scan(root string, o *Owned) (out []Entry, missing []string, err error) {
	files, err := OwnedGoFiles(root, o)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range files {
		src, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				missing = append(missing, f)
				continue
			}
			return nil, nil, err
		}
		es, err := Analyze(f, src)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, es...)
	}
	sortEntries(out)
	return out, missing, nil
}

func sortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Func != b.Func {
			return a.Func < b.Func
		}
		return a.Kind < b.Kind
	})
}

// ---- grandfather comparison ----

// Check compares the offenders with the grandfather list. It returns the
// problems (each fails the run) and notes (informational).
func Check(offenders []Entry, gf *Grandfather) (problems, notes []string) {
	granted := map[key]Entry{}
	for _, e := range gf.Entries {
		granted[e.key()] = e
	}
	now := map[key]bool{}
	for _, o := range offenders {
		now[o.key()] = true
		g, ok := granted[o.key()]
		switch {
		case !ok:
			problems = append(problems, "new offender: "+o.String())
		case o.Value > g.Value:
			problems = append(problems, fmt.Sprintf("grew: %s (grandfathered at %d)", o, g.Value))
		case o.Value < g.Value:
			notes = append(notes, fmt.Sprintf("shrunk: %s %s [%s]: lower the grandfathered value from %d to %d",
				o.File, o.Func, o.Kind, g.Value, o.Value))
		}
	}
	for _, g := range gf.Entries {
		if !now[g.key()] {
			problems = append(problems, fmt.Sprintf(
				"stale entry: %s %s [%s %d] no longer offends; remove it from the grandfather file (the list only shrinks)",
				g.File, g.Func, g.Kind, g.Value))
		}
	}
	sort.Strings(problems)
	sort.Strings(notes)
	return problems, notes
}

// Bootstrap writes the grandfather file from the current offenders. It
// refuses to overwrite an existing file.
func Bootstrap(path string, offenders []Entry) error {
	data, err := json.MarshalIndent(Grandfather{Entries: append([]Entry{}, offenders...)}, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; refusing to overwrite (the list only shrinks: edit it by hand)", path)
		}
		return err
	}
	_, werr := f.Write(append(data, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func LoadGrandfather(path string) (*Grandfather, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var g Grandfather
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, e := range g.Entries {
		if e.File == "" || e.Value <= 0 || (e.Kind != KindFunlen && e.Kind != KindCyclo && e.Kind != KindFilelen) {
			return nil, fmt.Errorf("%s: entry %d is malformed: %+v", path, i, e)
		}
	}
	return &g, nil
}

func LoadOwned(path string) (*Owned, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var o Owned
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &o, nil
}

func countByKind(es []Entry) map[string]int {
	m := map[string]int{}
	for _, e := range es {
		m[e.Kind]++
	}
	return m
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("lintcaps", flag.ContinueOnError)
	fl.SetOutput(stderr)
	ownedPath := fl.String("owned", "", "owned-paths JSON file (required)")
	gfPath := fl.String("grandfather", "", "grandfather JSON file (required)")
	boot := fl.Bool("bootstrap", false, "write the grandfather file from the current offenders; refuses if it exists")
	root := fl.String("root", ".", "repository root the owned paths are relative to")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *ownedPath == "" || *gfPath == "" {
		fmt.Fprintln(stderr, "usage: lintcaps -owned <owned-paths.json> -grandfather <lint-grandfather.json> [-bootstrap]")
		return 2
	}
	o, err := LoadOwned(*ownedPath)
	if err != nil {
		fmt.Fprintln(stderr, "lintcaps:", err)
		return 2
	}

	if *boot {
		if _, err := os.Stat(*gfPath); err == nil {
			fmt.Fprintf(stderr, "lintcaps: %s already exists; refusing to overwrite (the list only shrinks: edit it by hand)\n", *gfPath)
			return 2
		}
	}
	offenders, missing, err := Scan(*root, o)
	if err != nil {
		fmt.Fprintln(stderr, "lintcaps:", err)
		return 2
	}

	if *boot {
		if err := Bootstrap(*gfPath, offenders); err != nil {
			fmt.Fprintln(stderr, "lintcaps:", err)
			return 2
		}
		c := countByKind(offenders)
		fmt.Fprintf(stdout, "lintcaps: wrote %s with %d entries (funlen=%d cyclo=%d filelen=%d)\n",
			*gfPath, len(offenders), c[KindFunlen], c[KindCyclo], c[KindFilelen])
		return 0
	}

	gf, err := LoadGrandfather(*gfPath)
	if err != nil {
		fmt.Fprintln(stderr, "lintcaps:", err)
		return 2
	}
	problems, notes := Check(offenders, gf)
	for _, m := range missing {
		problems = append(problems, "stale entry: "+m+" is listed in the owned-paths file but does not exist; regenerate owned-paths.json")
	}
	for _, n := range notes {
		fmt.Fprintln(stdout, "lintcaps: note:", n)
	}
	for _, p := range problems {
		fmt.Fprintln(stderr, "lintcaps: FAIL:", p)
	}
	fmt.Fprintf(stdout, "lintcaps: %d offender(s), %d grandfathered, %d problem(s)\n",
		len(offenders), len(gf.Entries), len(problems))
	if len(problems) > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
