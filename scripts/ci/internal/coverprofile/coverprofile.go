// Package coverprofile parses and merges Go coverprofiles for the CI gate
// tools under scripts/ci.
package coverprofile

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ModulePrefix is stripped from profile paths to get repo relative paths.
const ModulePrefix = "github.com/doodlemania2/claviger/"

// Block is one coverprofile entry.
type Block struct {
	File      string // repo relative, slash separated
	StartLine int
	StartCol  int
	EndLine   int
	EndCol    int
	NumStmt   int
	Count     int
}

// Key identifies a block across profiles: file:start-end.
func (b Block) Key() string {
	return fmt.Sprintf("%s:%d.%d-%d.%d", b.File, b.StartLine, b.StartCol, b.EndLine, b.EndCol)
}

// Covered reports whether the block ran at least once.
func (b Block) Covered() bool { return b.Count > 0 }

// Parse reads one coverprofile. Paths are made repo relative by stripping
// ModulePrefix.
func Parse(r io.Reader) ([]Block, error) {
	var out []Block
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		b, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, b)
	}
	return out, sc.Err()
}

func parseLine(line string) (Block, error) {
	var b Block
	colon := strings.LastIndex(line, ":")
	if colon < 0 {
		return b, fmt.Errorf("malformed block %q", line)
	}
	b.File = strings.TrimPrefix(line[:colon], ModulePrefix)
	var sl, sc, el, ec, ns, cnt int
	if _, err := fmt.Sscanf(line[colon+1:], "%d.%d,%d.%d %d %d", &sl, &sc, &el, &ec, &ns, &cnt); err != nil {
		return b, fmt.Errorf("malformed block %q: %v", line, err)
	}
	b.StartLine, b.StartCol, b.EndLine, b.EndCol, b.NumStmt, b.Count = sl, sc, el, ec, ns, cnt
	return b, nil
}

// ParseFile reads a coverprofile from disk.
func ParseFile(name string) ([]Block, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// Merge combines profiles, keeping one block per file:start-end with the
// highest count. The result is sorted by file and position.
func Merge(profiles ...[]Block) []Block {
	m := map[string]Block{}
	for _, p := range profiles {
		for _, b := range p {
			k := b.Key()
			if cur, ok := m[k]; ok {
				if b.Count > cur.Count {
					cur.Count = b.Count
				}
				if b.NumStmt > cur.NumStmt {
					cur.NumStmt = b.NumStmt
				}
				m[k] = cur
			} else {
				m[k] = b
			}
		}
	}
	out := make([]Block, 0, len(m))
	for _, b := range m {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.StartCol != b.StartCol {
			return a.StartCol < b.StartCol
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		return a.EndCol < b.EndCol
	})
	return out
}

// ParseAndMerge reads every named profile and merges them.
func ParseAndMerge(names []string) ([]Block, error) {
	var all [][]Block
	for _, n := range names {
		b, err := ParseFile(n)
		if err != nil {
			return nil, err
		}
		all = append(all, b)
	}
	return Merge(all...), nil
}
