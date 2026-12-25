// Command coverfloor enforces coverage floors on the code this fork owns, and
// only lets those floors rise.
//
//	go run ./scripts/ci/coverfloor -profile a.out [-profile b.out] [-owned FILE] [-floors FILE] [--write]
//	go run ./scripts/ci/coverfloor lowered --base OLD.json --head NEW.json
//
// Groups are measured from the merged coverprofiles (statement weighted). A
// statement is covered when any test ran it; the OWN TESTS column shows how
// much the package's own tests ran (profile argument "apis@a.out", see
// coverprofile.SplitArg):
//
//	pkg:<dir>    an owned (fork-only) package
//	owned:<dir>  the owned files of a directory shared with upstream
//	total        every owned statement
//
// A group present in the floors file must meet its floor. A group with no
// floor is REPORT-ONLY: its proposed floor is printed and it passes. A floor
// group with no blocks in the profiles at all fails (the tests that cover it
// did not run); one that appears with zero statements only warns. --write
// raises floors to floor(measured)-2 (never lowers) and adds missing groups.
// Milestones in the floors file are checked only by the lowered subcommand.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/doodlemania2/claviger/scripts/ci/internal/coverprofile"
	"github.com/doodlemania2/claviger/scripts/ci/internal/owned"
)

const (
	defaultOwned  = ".github/owned-paths.json"
	defaultFloors = ".github/coverage-floors.json"
	totalGroup    = "total"
	margin        = 2 // floor = floor(measured) - margin
)

// Milestone is a dated minimum on the way to the target.
type Milestone struct {
	Date string `json:"date"`
	Min  int    `json:"min"`
}

// Floors is the content of .github/coverage-floors.json.
type Floors struct {
	Target     int            `json:"target"`
	Milestones []Milestone    `json:"milestones"`
	Floors     map[string]int `json:"floors"`
}

// Stat is the statement tally of one group.
type Stat struct{ Stmts, Covered int }

// Pct is the statement coverage percent (0 when there are no statements).
func (s Stat) Pct() float64 {
	if s.Stmts == 0 {
		return 0
	}
	return 100 * float64(s.Covered) / float64(s.Stmts)
}

// Groups tallies the merged blocks into pkg:, owned: and total groups. Blocks
// of files that are not owned are ignored. A group appears in the result only
// when at least one block belongs to it; total is always present.
func Groups(blocks []coverprofile.Block, o *owned.File) map[string]*Stat {
	pk, files := o.PackageSet(), o.FileSet()
	out := map[string]*Stat{totalGroup: {}}
	add := func(g string, b coverprofile.Block) {
		s := out[g]
		if s == nil {
			s = &Stat{}
			out[g] = s
		}
		s.Stmts += b.NumStmt
		if b.Covered() {
			s.Covered += b.NumStmt
		}
	}
	for _, b := range blocks {
		dir := path.Dir(b.File)
		switch {
		case pk[dir]:
			add("pkg:"+dir, b)
		case files[b.File]:
			add("owned:"+dir, b)
		default:
			continue
		}
		add(totalGroup, b)
	}
	return out
}

// Row is one line of the check table.
type Row struct {
	Group    string
	Stat     Stat // covered by any test
	Own      Stat // covered by the package's own tests; printed, never compared with the floor
	Present  bool // the group has at least one block in the profiles
	Floor    int
	HasFloor bool
	Proposed int // floor(measured)-margin, clamped at 0
	Status   string
	Fail     bool
}

func proposed(s Stat) int {
	p := int(math.Floor(s.Pct())) - margin
	if p < 0 {
		return 0
	}
	return p
}

// Evaluate compares the measured groups with the floors. Rows are ordered
// total first, then by group name.
func Evaluate(stats map[string]*Stat, f *Floors) []Row {
	names := map[string]bool{}
	for g := range stats {
		names[g] = true
	}
	for g := range f.Floors {
		names[g] = true
	}
	rows := make([]Row, 0, len(names))
	for g := range names {
		r := Row{Group: g}
		if s, ok := stats[g]; ok {
			r.Stat, r.Present = *s, true
		}
		r.Floor, r.HasFloor = f.Floors[g]
		r.Proposed = proposed(r.Stat)
		switch {
		case r.HasFloor && !r.Present:
			r.Status, r.Fail = "FAIL (not in profiles)", true
		case r.HasFloor && r.Stat.Stmts == 0:
			r.Status = "WARN (no statements)"
		case r.HasFloor && r.Stat.Pct() < float64(r.Floor):
			r.Status, r.Fail = "FAIL", true
		case r.HasFloor:
			r.Status = "ok"
		case r.Stat.Stmts == 0:
			r.Status = "REPORT-ONLY"
		default:
			r.Status = fmt.Sprintf("REPORT-ONLY (propose floor %d)", r.Proposed)
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].Group, rows[j].Group
		if (a == totalGroup) != (b == totalGroup) {
			return a == totalGroup
		}
		return a < b
	})
	return rows
}

// PrintTable writes the check table.
func PrintTable(w io.Writer, rows []Row) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "GROUP\tMEASURED\tOWN TESTS\tFLOOR\tSTMTS\tSTATUS")
	for _, r := range rows {
		measured, own, floor := "-", "-", "-"
		if r.Present {
			measured = fmt.Sprintf("%.1f%%", r.Stat.Pct())
			own = fmt.Sprintf("%.1f%%", r.Own.Pct())
		}
		if r.HasFloor {
			floor = fmt.Sprintf("%d%%", r.Floor)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", r.Group, measured, own, floor, r.Stat.Stmts, r.Status)
	}
	tw.Flush()
}

// Raise lifts floors to floor(measured)-2 where that is higher and adds
// groups that have none. It never lowers a floor. It returns one line per
// change, sorted.
func Raise(f *Floors, stats map[string]*Stat) []string {
	if f.Floors == nil {
		f.Floors = map[string]int{}
	}
	var changes []string
	for g, s := range stats {
		if s.Stmts == 0 {
			continue
		}
		p := proposed(*s)
		old, has := f.Floors[g]
		switch {
		case !has:
			f.Floors[g] = p
			changes = append(changes, fmt.Sprintf("%s: added floor %d", g, p))
		case p > old:
			f.Floors[g] = p
			changes = append(changes, fmt.Sprintf("%s: raised floor %d -> %d", g, old, p))
		}
	}
	sort.Strings(changes)
	return changes
}

// Lowered returns the reasons head is not an acceptable successor of base:
// a floor that decreased or disappeared, or milestones that are not strictly
// ascending in date and min or do not end at the target.
func Lowered(base, head *Floors) []string {
	var out []string
	groups := make([]string, 0, len(base.Floors))
	for g := range base.Floors {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		old := base.Floors[g]
		now, ok := head.Floors[g]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("floor %s removed (was %d)", g, old))
		case now < old:
			out = append(out, fmt.Sprintf("floor %s lowered %d -> %d", g, old, now))
		}
	}
	return append(out, checkMilestones(head)...)
}

func checkMilestones(f *Floors) []string {
	var out []string
	if len(f.Milestones) == 0 {
		return []string{"no milestones; they must end at the target"}
	}
	var prev time.Time
	for i, m := range f.Milestones {
		d, err := time.Parse("2006-01-02", m.Date)
		if err != nil {
			out = append(out, fmt.Sprintf("milestone %d: bad date %q (want YYYY-MM-DD)", i+1, m.Date))
			continue
		}
		if i > 0 {
			if !d.After(prev) {
				out = append(out, fmt.Sprintf("milestone %s: date does not ascend", m.Date))
			}
			if m.Min <= f.Milestones[i-1].Min {
				out = append(out, fmt.Sprintf("milestone %s: min %d does not ascend (previous %d)", m.Date, m.Min, f.Milestones[i-1].Min))
			}
		}
		prev = d
	}
	if last := f.Milestones[len(f.Milestones)-1]; last.Min != f.Target {
		out = append(out, fmt.Sprintf("last milestone min %d != target %d", last.Min, f.Target))
	}
	return out
}

func loadFloors(name string) (*Floors, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	f := &Floors{}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if f.Floors == nil {
		f.Floors = map[string]int{}
	}
	return f, nil
}

func saveFloors(name string, f *Floors) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(b, '\n'), 0o644)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "lowered" {
		return runLowered(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "check" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("coverfloor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var profiles multiFlag
	fs.Var(&profiles, "profile", "coverprofile to read, or <package dir>@<file> for a -coverpkg one (repeatable)")
	ownedFile := fs.String("owned", defaultOwned, "owned-paths file")
	floorsFile := fs.String("floors", defaultFloors, "coverage floors file")
	write := fs.Bool("write", false, "raise floors to floor(measured)-2 and add missing groups")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(profiles) == 0 {
		fmt.Fprintln(stderr, "usage: coverfloor -profile a.out [-profile b.out] [--write]\n       coverfloor lowered --base OLD --head NEW")
		return 2
	}
	o, err := owned.Load(*ownedFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	floors, err := loadFloors(*floorsFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	blocks, own, err := coverprofile.ParseAndMerge(profiles)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	stats := Groups(blocks, o)
	if *write {
		changes := Raise(floors, stats)
		if err := saveFloors(*floorsFile, floors); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		for _, c := range changes {
			fmt.Fprintln(stdout, c)
		}
		fmt.Fprintf(stdout, "wrote %s (%d changes)\n", *floorsFile, len(changes))
		return 0
	}
	rows := Evaluate(stats, floors)
	direct := Groups(own, o)
	for i := range rows {
		if s, ok := direct[rows[i].Group]; ok {
			rows[i].Own = *s
		}
	}
	PrintTable(stdout, rows)
	failed := 0
	for _, r := range rows {
		if r.Fail {
			failed++
		}
		if strings.HasPrefix(r.Status, "WARN") {
			fmt.Fprintf(stderr, "warning: %s has floor %d but no statements in the profiles\n", r.Group, r.Floor)
		}
	}
	if failed > 0 {
		fmt.Fprintf(stderr, "coverfloor: %d group(s) below their floor or missing\n", failed)
		return 1
	}
	return 0
}

func runLowered(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lowered", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseFile := fs.String("base", "", "old floors file")
	headFile := fs.String("head", defaultFloors, "new floors file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baseFile == "" {
		fmt.Fprintln(stderr, "usage: coverfloor lowered --base OLD --head NEW")
		return 2
	}
	head, err := loadFloors(*headFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	base, err := loadFloors(*baseFile)
	if os.IsNotExist(err) {
		fmt.Fprintf(stdout, "no base floors file %s; checking head only\n", *baseFile)
		base = &Floors{Floors: map[string]int{}}
	} else if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if problems := Lowered(base, head); len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "coverfloor: "+p)
		}
		return 1
	}
	fmt.Fprintf(stdout, "floors only rise: %d floors, %d milestones ok\n", len(head.Floors), len(head.Milestones))
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
