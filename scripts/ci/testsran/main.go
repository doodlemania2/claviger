// Command testsran fails a CI job whose test run proved nothing.
//
// A green exit code from `go test` is not evidence that tests ran: a package
// filter that matches nothing, a build tag that hides every test, or a suite
// that skips everything all exit 0. testsran reads the verbose (or -json)
// output and requires a minimum number of tests to have passed or failed in every input
// file: one empty log (a shard whose -run filter matched nothing) must not be
// hidden by the other logs' counts.
//
// Usage:
//
//	go run ./scripts/ci/testsran [-min 1] <go test -v output file>...
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Counts is what one input (or the total) contained.
type Counts struct {
	Passed      int
	Failed      int
	Skipped     int
	FailPackage int // "FAIL <pkg>" lines, or package-level fail actions
	Panics      int
}

// Add accumulates o into c.
func (c *Counts) Add(o Counts) {
	c.Passed += o.Passed
	c.Failed += o.Failed
	c.Skipped += o.Skipped
	c.FailPackage += o.FailPackage
	c.Panics += o.Panics
}

func (c Counts) String() string {
	return fmt.Sprintf("passed=%d failed=%d skipped=%d fail-packages=%d panics=%d",
		c.Passed, c.Failed, c.Skipped, c.FailPackage, c.Panics)
}

var (
	reResult  = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP):`)
	reFailPkg = regexp.MustCompile(`^FAIL(\s|$)`)
	rePanic   = regexp.MustCompile(`^\s*panic: `)
)

type jsonEvent struct {
	Action string
	Test   string
	Output string
}

// Parse reads go test -v text output and/or go test -json output.
func Parse(r io.Reader) (Counts, error) {
	var c Counts
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			countLine(&c, strings.TrimRight(line, "\r\n"))
		}
		if err == io.EOF {
			return c, nil
		}
		if err != nil {
			return c, err
		}
	}
}

func countLine(c *Counts, line string) {
	if strings.HasPrefix(line, "{") {
		var ev jsonEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Action != "" {
			countEvent(c, ev)
			return
		}
	}
	countText(c, line)
}

func countEvent(c *Counts, ev jsonEvent) {
	switch ev.Action {
	case "pass", "fail", "skip":
		if ev.Test == "" {
			if ev.Action == "fail" {
				c.FailPackage++
			}
			return
		}
		switch ev.Action {
		case "pass":
			c.Passed++
		case "fail":
			c.Failed++
		case "skip":
			c.Skipped++
		}
	case "output":
		if rePanic.MatchString(ev.Output) {
			c.Panics++
		}
	}
}

func countText(c *Counts, line string) {
	if m := reResult.FindStringSubmatch(line); m != nil {
		switch m[1] {
		case "PASS":
			c.Passed++
		case "FAIL":
			c.Failed++
		case "SKIP":
			c.Skipped++
		}
		return
	}
	if reFailPkg.MatchString(line) {
		c.FailPackage++
	}
	if rePanic.MatchString(line) {
		c.Panics++
	}
}

// Verdict returns the reasons the run does not count as green. Empty means ok.
func Verdict(total Counts, min int) []string {
	var why []string
	if total.FailPackage > 0 {
		why = append(why, fmt.Sprintf("%d FAIL package line(s)", total.FailPackage))
	}
	if total.Panics > 0 {
		why = append(why, fmt.Sprintf("%d panic(s)", total.Panics))
	}
	if total.Failed > 0 {
		why = append(why, fmt.Sprintf("%d failed test(s)", total.Failed))
	}
	if total.Passed+total.Failed == 0 && total.Skipped > 0 {
		why = append(why, fmt.Sprintf("every test was skipped (%d skipped, none ran)", total.Skipped))
	}
	if ran := total.Passed + total.Failed; ran < min {
		why = append(why, fmt.Sprintf("only %d test(s) ran, need at least %d", ran, min))
	}
	return why
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("testsran", flag.ContinueOnError)
	fs.SetOutput(stderr)
	min := fs.Int("min", 1, "minimum number of passed+failed tests in each file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: testsran [-min 1] <go test -v output file>...")
		return 2
	}

	var total Counts
	var reasons []string
	for _, path := range fs.Args() {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, "testsran:", err)
			return 2
		}
		c, err := Parse(f)
		f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "testsran: %s: %v\n", path, err)
			return 2
		}
		fmt.Fprintf(stdout, "%s: %s\n", path, c)
		total.Add(c)
		for _, w := range Verdict(c, *min) {
			reasons = append(reasons, path+": "+w)
		}
	}
	fmt.Fprintf(stdout, "total: %s\n", total)

	if len(reasons) > 0 {
		for _, w := range reasons {
			fmt.Fprintln(stderr, "testsran: FAIL:", w)
		}
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
