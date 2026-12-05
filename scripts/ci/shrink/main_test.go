package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gfBase = `{"entries":[{"file":"a.go","func":"f","kind":"cyclo","value":11},{"file":"b.go","func":"g","kind":"funlen","value":90}]}`

func TestGrandfatherGrowth(t *testing.T) {
	cases := map[string]struct {
		head string
		want string
	}{
		"same":        {gfBase, ""},
		"shrunk":      {`{"entries":[{"file":"a.go","func":"f","kind":"cyclo","value":10}]}`, ""},
		"value moved": {`{"entries":[{"file":"a.go","func":"f","kind":"cyclo","value":20},{"file":"b.go","func":"g","kind":"funlen","value":90}]}`, ""},
		"grew":        {`{"entries":[{"file":"a.go","func":"f","kind":"cyclo","value":11},{"file":"a.go","func":"h","kind":"cyclo","value":12},{"file":"b.go","func":"g","kind":"funlen","value":90}]}`, "a.go grew from 1 to 2"},
		"new file":    {`{"entries":[{"file":"a.go","func":"f","kind":"cyclo","value":11},{"file":"c.go","func":"h","kind":"cyclo","value":12}]}`, "new file c.go"},
	}
	for name, c := range cases {
		got, err := GrandfatherGrowth([]byte(gfBase), []byte(c.head))
		if err != nil {
			t.Fatal(name, err)
		}
		if strings.Join(got, ";") == "" != (c.want == "") || (c.want != "" && !strings.Contains(strings.Join(got, ";"), c.want)) {
			t.Errorf("%s: got %v, want %q", name, got, c.want)
		}
	}
	if _, err := GrandfatherGrowth([]byte("{"), []byte(gfBase)); err == nil {
		t.Error("bad base accepted")
	}
	if _, err := GrandfatherGrowth([]byte(gfBase), []byte("{")); err == nil {
		t.Error("bad head accepted")
	}
}

const piiBase = `{"entries":[{"pattern":"+1500","reason":"x","file":"tools/sms/*"}]}`

func TestPIIAdditions(t *testing.T) {
	got, err := PIIAdditions([]byte(piiBase), []byte(piiBase))
	if err != nil || len(got) != 0 {
		t.Fatalf("same: %v %v", got, err)
	}
	got, _ = PIIAdditions([]byte(piiBase), []byte(`{"entries":[]}`))
	if len(got) != 0 {
		t.Fatalf("removal flagged: %v", got)
	}
	got, _ = PIIAdditions([]byte(piiBase), []byte(`{"entries":[{"pattern":"+1500","reason":"edited reason","file":"tools/sms/*"},{"pattern":"bob@x.org","reason":"y","file":"a/*"}]}`))
	if len(got) != 1 || !strings.Contains(got[0], "bob@x.org") {
		t.Fatalf("addition: %v", got)
	}
	if _, err := PIIAdditions([]byte("{"), []byte(piiBase)); err == nil {
		t.Error("bad base accepted")
	}
	if _, err := PIIAdditions([]byte(piiBase), []byte("{")); err == nil {
		t.Error("bad head accepted")
	}
}

func TestLineAdditions(t *testing.T) {
	base := "# header\nabc:file:rule:1\n\n"
	if got := LineAdditions([]byte(base), []byte("# changed comment\n\nabc:file:rule:1\n")); len(got) != 0 {
		t.Fatalf("comment edit flagged: %v", got)
	}
	got := LineAdditions([]byte(base), []byte(base+"def:file:rule:2\n# note\n"))
	if len(got) != 1 || got[0] != "def:file:rule:2" {
		t.Fatalf("got %v", got)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	w := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base, head := w("base", "a\n"), w("head", "a\nb\n")
	call := func(args ...string) (int, string, string) {
		var o, e bytes.Buffer
		c := run(args, &o, &e)
		return c, o.String(), e.String()
	}
	if c, _, e := call("-kind", "lines", "-base", base, "-head", head); c != 1 || !strings.Contains(e, "  b") {
		t.Fatalf("growth: %d %s", c, e)
	}
	if c, o, _ := call("-kind", "lines", "-base", head, "-head", base); c != 0 || !strings.Contains(o, "did not grow") {
		t.Fatalf("shrink: %d %s", c, o)
	}
	if c, o, _ := call("-kind", "lines", "-base", filepath.Join(dir, "none"), "-head", head); c != 0 || !strings.Contains(o, "being introduced") {
		t.Fatalf("first introduction: %d %s", c, o)
	}
	gfBaseF, gfHead := w("gb.json", gfBase), w("gh.json", `{"entries":[{"file":"z.go","func":"f","kind":"cyclo","value":11}]}`)
	if c, _, e := call("-kind", "grandfather", "-base", gfBaseF, "-head", gfHead); c != 1 || !strings.Contains(e, "new file z.go") {
		t.Fatalf("grandfather: %d %s", c, e)
	}
	pb, ph := w("pb.json", piiBase), w("ph.json", `{"entries":[{"pattern":"n","reason":"r","file":"f"}]}`)
	if c, _, e := call("-kind", "pii", "-base", pb, "-head", ph); c != 1 || !strings.Contains(e, "n (file f)") {
		t.Fatalf("pii: %d %s", c, e)
	}
	// usage and error paths
	if c, _, _ := call(); c != 2 {
		t.Fatalf("usage: %d", c)
	}
	if c, _, _ := call("-bogus"); c != 2 {
		t.Fatalf("bad flag: %d", c)
	}
	if c, _, _ := call("-kind", "lines", "-base", base, "-head", filepath.Join(dir, "none")); c != 2 {
		t.Fatalf("missing head: %d", c)
	}
	if c, _, e := call("-kind", "nope", "-base", base, "-head", head); c != 2 || !strings.Contains(e, "unknown kind") {
		t.Fatalf("unknown kind: %d %s", c, e)
	}
	bad := w("bad.json", "{")
	if c, _, _ := call("-kind", "pii", "-base", bad, "-head", ph); c != 2 {
		t.Fatalf("bad json: %d", c)
	}
	if c, _, _ := call("-kind", "lines", "-base", dir, "-head", head); c != 2 {
		t.Fatalf("unreadable base: %d", c)
	}
}
