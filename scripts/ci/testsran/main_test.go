package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func parse(t *testing.T, s string) Counts {
	t.Helper()
	c, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGreenRun(t *testing.T) {
	c := parse(t, "=== RUN   TestA\n--- PASS: TestA (0.00s)\n=== RUN   TestA/sub\n    --- PASS: TestA/sub (0.00s)\nPASS\nok  \tpkg\t0.1s\n")
	if c.Passed != 2 || c.Failed != 0 || c.Skipped != 0 {
		t.Fatalf("counts: %+v", c)
	}
	if why := Verdict(c, 1); len(why) != 0 {
		t.Fatalf("expected green, got %v", why)
	}
}

func TestZeroTestsIsRed(t *testing.T) {
	c := parse(t, "testing: warning: no tests to run\nPASS\nok  \tpkg\t0.1s [no tests to run]\n")
	if why := Verdict(c, 1); len(why) == 0 {
		t.Fatal("zero tests must be red")
	}
	// -min 0 opts out of the floor.
	if why := Verdict(c, 0); len(why) != 0 {
		t.Fatalf("min 0 should pass, got %v", why)
	}
}

func TestAllSkippedIsRed(t *testing.T) {
	c := parse(t, "--- SKIP: TestA (0.00s)\n--- SKIP: TestB (0.00s)\nPASS\nok pkg 0.1s\n")
	if c.Skipped != 2 {
		t.Fatalf("counts: %+v", c)
	}
	if why := Verdict(c, 0); len(why) == 0 {
		t.Fatal("all-skipped must be red even with min 0")
	}
	if why := Verdict(c, 1); len(why) == 0 {
		t.Fatal("all-skipped must be red")
	}
}

func TestSkipsAmongPassesAreFine(t *testing.T) {
	c := parse(t, "--- PASS: TestA (0.00s)\n--- SKIP: TestB (0.00s)\nok pkg 0.1s\n")
	if why := Verdict(c, 1); len(why) != 0 {
		t.Fatalf("got %v", why)
	}
}

func TestFailPackageLineIsRed(t *testing.T) {
	c := parse(t, "--- PASS: TestA (0.00s)\nFAIL\tpkg [build failed]\nFAIL\n")
	if c.FailPackage != 2 {
		t.Fatalf("counts: %+v", c)
	}
	if why := Verdict(c, 1); len(why) == 0 {
		t.Fatal("FAIL package line must be red")
	}
}

func TestFailedTestIsRed(t *testing.T) {
	c := parse(t, "--- FAIL: TestA (0.00s)\n--- PASS: TestB (0.00s)\n")
	if why := Verdict(c, 1); len(why) == 0 {
		t.Fatal("failed test must be red")
	}
}

func TestPanicIsRed(t *testing.T) {
	c := parse(t, "--- PASS: TestA (0.00s)\npanic: boom [recovered]\n")
	if c.Panics != 1 {
		t.Fatalf("counts: %+v", c)
	}
	if why := Verdict(c, 1); len(why) == 0 {
		t.Fatal("panic must be red")
	}
}

func TestJSONGreen(t *testing.T) {
	in := `{"Action":"run","Package":"p","Test":"TestA"}
{"Action":"output","Package":"p","Test":"TestA","Output":"--- PASS: TestA\n"}
{"Action":"pass","Package":"p","Test":"TestA","Elapsed":0}
{"Action":"pass","Package":"p","Test":"TestA/sub","Elapsed":0}
{"Action":"skip","Package":"p","Test":"TestB","Elapsed":0}
{"Action":"pass","Package":"p","Elapsed":0.1}
`
	c := parse(t, in)
	if c.Passed != 2 || c.Skipped != 1 || c.FailPackage != 0 {
		t.Fatalf("counts: %+v", c)
	}
	if why := Verdict(c, 1); len(why) != 0 {
		t.Fatalf("got %v", why)
	}
}

func TestJSONRedCases(t *testing.T) {
	pkgFail := `{"Action":"pass","Package":"p","Test":"TestA"}
{"Action":"fail","Package":"p","Elapsed":0.1}
`
	if why := Verdict(parse(t, pkgFail), 1); len(why) == 0 {
		t.Fatal("package fail action must be red")
	}
	allSkip := `{"Action":"skip","Package":"p","Test":"TestA"}
{"Action":"pass","Package":"p"}
`
	if why := Verdict(parse(t, allSkip), 0); len(why) == 0 {
		t.Fatal("all-skipped json must be red")
	}
	none := `{"Action":"output","Package":"p","Output":"ok  \tp\t0.1s [no tests to run]\n"}
{"Action":"pass","Package":"p"}
`
	if why := Verdict(parse(t, none), 1); len(why) == 0 {
		t.Fatal("zero-test json must be red")
	}
	pan := `{"Action":"pass","Package":"p","Test":"TestA"}
{"Action":"output","Package":"p","Test":"TestB","Output":"panic: boom\n"}
`
	if why := Verdict(parse(t, pan), 1); len(why) == 0 {
		t.Fatal("json panic must be red")
	}
}

func TestMinFloor(t *testing.T) {
	c := parse(t, "--- PASS: TestA (0.00s)\n")
	if why := Verdict(c, 2); len(why) == 0 {
		t.Fatal("1 test with -min 2 must be red")
	}
}

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	bad := filepath.Join(dir, "bad.txt")
	os.WriteFile(good, []byte("--- PASS: TestA (0.00s)\n"), 0o644)
	os.WriteFile(bad, []byte("ok pkg 0.1s [no tests to run]\n"), 0o644)

	var out, errb bytes.Buffer
	if code := run([]string{good}, &out, &errb); code != 0 {
		t.Fatalf("good: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "good.txt: passed=1") || !strings.Contains(out.String(), "total:") {
		t.Fatalf("output missing counts: %s", out.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{good, bad}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "bad.txt: only 0 test(s) ran") {
		t.Fatalf("min applies per file, an empty log must not hide behind a full one: %d %s", code, errb.String())
	}
	if strings.Contains(errb.String(), "good.txt") {
		t.Fatalf("good file blamed: %s", errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"-min", "0", bad}, &out, &errb); code != 0 {
		t.Fatalf("-min 0 opts out: %d %s", code, errb.String())
	}
	if code := run([]string{bad}, &out, &errb); code != 1 {
		t.Fatalf("bad: %d", code)
	}
	if code := run([]string{filepath.Join(dir, "missing")}, &out, &errb); code != 2 {
		t.Fatalf("missing file: %d", code)
	}
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("no args: %d", code)
	}
}
