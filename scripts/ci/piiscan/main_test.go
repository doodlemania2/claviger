package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The values below are invented for the test. The private key header is split
// so this file does not itself look like a committed key.
const keyHeader = "-----BEGIN " + "RSA PRIVATE KEY-----"

func scan(t *testing.T, text string, allow *Allowlist) []Finding {
	t.Helper()
	return ScanText("x.go", text, allow)
}

func TestEmailAtRealLookingDomainIsFound(t *testing.T) {
	got := scan(t, `contact := "jane.doe@gmail.com"`, nil)
	if len(got) != 1 || got[0].Kind != "email" || got[0].Line != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestReservedEmailDomainsPass(t *testing.T) {
	for _, e := range []string{
		"a@example.com", "a@example.org", "a@example.net", "a@mail.example.com",
		"a@host.example", "a@foo.test", "a@foo.invalid", "a@localhost", "a@db.localhost",
		"A@EXAMPLE.COM",
	} {
		if got := scan(t, "x "+e+" y", nil); len(got) != 0 {
			t.Errorf("%s should pass, got %+v", e, got)
		}
	}
	// Look-alikes are not reserved.
	for _, e := range []string{"a@example.com.evil.io", "a@notexample.com", "a@test.com"} {
		if got := scan(t, e, nil); len(got) != 1 {
			t.Errorf("%s should be found, got %+v", e, got)
		}
	}
}

func TestPhones(t *testing.T) {
	found := []string{
		"call +14155552671 now", "+442071838750", "(415) 555-2671", "415-555-2671",
		"1-415-555-2671", "415.555.2671", "+1 415 555 2671 ",
	}
	for _, p := range found {
		if got := scan(t, p, nil); len(got) != 1 || got[0].Kind != "phone" {
			t.Errorf("%q: got %+v", p, got)
		}
	}
	notFound := []string{
		"+12125550123", "(212) 555-0142", "212-555-0199", "+1 212 555 0100",
		"v1.2.3-4155552671", "id=abc+14155552671", "uuid 123e4567-e89b-12d3-a456-426614174000",
		"1234567890", "+1234567", "ts 1700000000000",
	}
	for _, p := range notFound {
		if got := scan(t, p, nil); len(got) != 0 {
			t.Errorf("%q should pass, got %+v", p, got)
		}
	}
	// 555-01xx is reserved, other 555 numbers are not.
	if got := scan(t, "212-555-0200", nil); len(got) != 1 {
		t.Errorf("555-0200 is outside the reserved range, got %+v", got)
	}
}

func TestPrivateKey(t *testing.T) {
	got := scan(t, "pem := `"+keyHeader+"\nMIIB\n`", nil)
	if len(got) != 1 || got[0].Kind != "private-key" || got[0].Line != 1 {
		t.Fatalf("got %+v", got)
	}
	// Split so secret scanners do not flag the fixture.
	for _, h := range []string{"-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN EC " + "PRIVATE KEY-----", "-----BEGIN OPENSSH " + "PRIVATE KEY-----"} {
		if got := scan(t, h, nil); len(got) != 1 {
			t.Errorf("%s: got %+v", h, got)
		}
	}
	if got := scan(t, "-----BEGIN PUBLIC KEY-----", nil); len(got) != 0 {
		t.Errorf("public key must pass, got %+v", got)
	}
}

func TestRedactionNeverPrintsTheValue(t *testing.T) {
	got := scan(t, "who: jane.doe@gmail.com phone +14155552671 (212) 555-1234", nil)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	want := map[string]string{"email": "ja***@gmail.com", "phone": "***71"}
	for _, f := range got {
		s := f.String()
		for _, secret := range []string{"jane.doe", "4155552671", "212", "1234"} {
			if strings.Contains(s, secret) {
				t.Errorf("%q leaks %q", s, secret)
			}
		}
		if strings.Contains(s, "555") {
			t.Errorf("%q leaks digits", s)
		}
		if f.Kind == "email" && f.Redacted != want["email"] {
			t.Errorf("email redaction %q", f.Redacted)
		}
	}
	if got[1].Redacted != "+***71" {
		t.Errorf("e164 redaction %q", got[1].Redacted)
	}
	if got[2].Redacted != "***34" {
		t.Errorf("us redaction %q", got[2].Redacted)
	}
	k := scan(t, keyHeader, nil)
	if strings.Contains(k[0].String(), "RSA") {
		t.Errorf("key redaction leaks type: %s", k[0])
	}
}

func TestAllowlist(t *testing.T) {
	al, err := ParseAllowlist([]byte(`{"entries":[
		{"pattern":"jane.doe@gmail.com","reason":"invented test value"},
		{"pattern":".*@fixtures\\.io","reason":"fixture domain"},
		{"pattern":"+14155552671","reason":"invented test number"},
		{"pattern":"-----BEGIN RSA PRIVATE KEY-----","reason":"test key","file":"testdata/*"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	text := "jane.doe@gmail.com bob@fixtures.io +14155552671 other@gmail.com\n" + keyHeader
	got := ScanText("pkg/a.go", text, al)
	// Only other@gmail.com and the key (file glob does not match pkg/a.go).
	if len(got) != 2 || got[0].Kind != "email" || got[1].Kind != "private-key" {
		t.Fatalf("got %+v", got)
	}
	if got := ScanText("testdata/k.pem", keyHeader, al); len(got) != 0 {
		t.Fatalf("file-scoped entry should apply, got %+v", got)
	}
	// Regex entries are anchored: a prefix must not allow a longer address.
	if got := ScanText("a.go", "x@fixtures.io.evil.com", al); len(got) != 1 {
		t.Fatalf("anchoring: %+v", got)
	}
}

func TestAllowlistRequiresReason(t *testing.T) {
	for _, doc := range []string{
		`{"entries":[{"pattern":"a@b.io"}]}`,
		`{"entries":[{"pattern":"a@b.io","reason":"  "}]}`,
		`{"entries":[{"pattern":"","reason":"why"}]}`,
		`not json`,
	} {
		if _, err := ParseAllowlist([]byte(doc)); err == nil {
			t.Errorf("%s should be rejected", doc)
		}
	}
}

func TestOwnedFilesWalk(t *testing.T) {
	root := t.TempDir()
	w := func(p, c string) {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(c), 0o644)
	}
	w("own/a.go", "package own")
	w("own/a_test.go", "package own")
	w("own/testdata/data.json", "{}")
	w("own/shared/s.go", "package shared") // shared code nested under an owned dir
	w("own/inner/i.go", "package inner")
	w("shared/b.go", "package shared")
	w("shared/c.go", "package shared")
	o := &Owned{Packages: []string{"own", "own/inner"}, Files: []string{"shared/c.go"}}
	got, err := OwnedFiles(root, o)
	if err != nil {
		t.Fatal(err)
	}
	want := "own/a.go own/a_test.go own/inner/i.go own/testdata/data.json shared/c.go"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

func TestRunEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	os.MkdirAll("own", 0o755)
	os.WriteFile("own/a.go", []byte("package own\n// ping jane.doe@gmail.com\n"), 0o644)
	os.WriteFile("own/bin.dat", []byte("\x00jane.doe@gmail.com"), 0o644)
	os.WriteFile("owned.json", []byte(`{"packages":["own"],"files":[]}`), 0o644)
	os.WriteFile("allow.json", []byte(`{"entries":[]}`), 0o644)
	os.WriteFile("allow2.json", []byte(`{"entries":[{"pattern":"jane.doe@gmail.com","reason":"invented"}]}`), 0o644)

	var out, errb bytes.Buffer
	if code := run([]string{"-allow", "allow.json", "-owned", "owned.json"}, &out, &errb); code != 1 {
		t.Fatalf("code %d: %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "own/a.go:2: email: ja***@gmail.com") || strings.Contains(out.String(), "jane.doe") {
		t.Fatalf("output: %s", out.String())
	}
	if strings.Contains(out.String(), "bin.dat:") {
		t.Fatalf("binary file scanned: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"-allow", "allow2.json", "-owned", "owned.json"}, &out, &errb); code != 0 {
		t.Fatalf("allowlisted should pass: %d %s", code, out.String())
	}
	// Explicit files override -owned.
	if code := run([]string{"-allow", "allow.json", "own/a.go"}, &out, &errb); code != 1 {
		t.Fatalf("explicit file: %d", code)
	}
	// An allowlist entry without a reason is a usage error.
	os.WriteFile("bad.json", []byte(`{"entries":[{"pattern":"x"}]}`), 0o644)
	if code := run([]string{"-allow", "bad.json", "own/a.go"}, &out, &errb); code != 2 {
		t.Fatalf("bad allowlist: %d", code)
	}
}
