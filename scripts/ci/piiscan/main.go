// Command piiscan fails when fork-owned files contain personal data:
// email addresses, phone numbers or private keys.
//
// Usage:
//
//	go run ./scripts/ci/piiscan -allow .github/pii-allowlist.json [-owned .github/owned-paths.json] [files...]
//
// With no files it scans the owned code listed in the -owned file: every text
// file (Go, tests, testdata, docs) under the owned packages, plus the owned
// files list. Findings are printed as file:line with the value redacted; the
// full value is never printed.
//
// Allowlist format:
//
//	{"entries":[{"pattern":"<exact string or regex>","reason":"...","file":"<optional path glob>"}]}
//
// A pattern allows a finding when it equals the matched value (case
// insensitive) or, as a regex anchored to the whole value, matches it. Every
// entry needs a reason. The optional file glob (path.Match syntax) limits an
// entry to matching files.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is one piece of suspected personal data.
type Finding struct {
	File     string
	Line     int
	Kind     string // email | phone | private-key
	Redacted string
	value    string // never printed
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.File, f.Line, f.Kind, f.Redacted)
}

// ---- allowlist ----

type AllowEntry struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
	File    string `json:"file,omitempty"`

	re *regexp.Regexp
}

type Allowlist struct {
	Entries []AllowEntry `json:"entries"`
}

// ParseAllowlist validates and compiles an allowlist document.
func ParseAllowlist(data []byte) (*Allowlist, error) {
	var a Allowlist
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("allowlist: %w", err)
	}
	for i := range a.Entries {
		e := &a.Entries[i]
		if strings.TrimSpace(e.Pattern) == "" {
			return nil, fmt.Errorf("allowlist entry %d: empty pattern", i)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return nil, fmt.Errorf("allowlist entry %d (%q): a reason is required", i, e.Pattern)
		}
		if e.File != "" {
			if _, err := path.Match(e.File, ""); err != nil {
				return nil, fmt.Errorf("allowlist entry %d: bad file glob: %w", i, err)
			}
		}
		// A pattern that is not valid regex is an exact string only.
		if re, err := regexp.Compile(`^(?:` + e.Pattern + `)$`); err == nil {
			e.re = re
		}
	}
	return &a, nil
}

func LoadAllowlist(p string) (*Allowlist, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ParseAllowlist(data)
}

// Allowed reports whether any entry covers one of the candidate renderings of
// a finding's value in the given file.
func (a *Allowlist) Allowed(file string, candidates ...string) bool {
	if a == nil {
		return false
	}
	for _, e := range a.Entries {
		if e.File != "" {
			if ok, _ := path.Match(e.File, filepath.ToSlash(file)); !ok {
				continue
			}
		}
		for _, c := range candidates {
			if strings.EqualFold(c, e.Pattern) || (e.re != nil && e.re.MatchString(c)) {
				return true
			}
		}
	}
	return false
}

// ---- detection ----

var (
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	reE164  = regexp.MustCompile(`\+\d{8,15}`)
	reUS    = regexp.MustCompile(`(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}`)
	reKey   = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)
)

var reservedTLDs = map[string]bool{"example": true, "test": true, "invalid": true, "localhost": true}
var reservedDomains = map[string]bool{"example.com": true, "example.org": true, "example.net": true}

// reservedDomain reports whether an email domain is one reserved for
// documentation and testing (RFC 2606 / 6761).
func reservedDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if reservedDomains[d] {
		return true
	}
	for r := range reservedDomains {
		if strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	if d == "localhost" {
		return true
	}
	if i := strings.LastIndex(d, "."); i >= 0 {
		return reservedTLDs[d[i+1:]]
	}
	return false
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// phoneBounded rejects a match that is a slice of a longer token: a digit,
// letter or dotted/dashed number on either side (UUIDs, versions, hashes).
func phoneBounded(s string, start, end int) bool {
	if start > 0 {
		p := s[start-1]
		if isWordByte(p) || p == '.' || p == '-' || p == '/' {
			return false
		}
	}
	if end < len(s) {
		n := s[end]
		if isWordByte(n) || ((n == '.' || n == '-') && end+1 < len(s) && isDigit(s[end+1])) {
			return false
		}
	}
	return true
}

// skipCountryPrefix moves a US number's start back over an optional "1-" or
// "+1 " country prefix so the boundary check sees what precedes the number.
func skipCountryPrefix(s string, start int) int {
	if start < 2 || strings.IndexByte(" .-", s[start-1]) < 0 || s[start-2] != '1' {
		return start
	}
	p := start - 2
	if p > 0 && s[p-1] == '+' {
		p--
	}
	// The "1" must itself start a token, or it belongs to a longer number.
	if p > 0 && (isWordByte(s[p-1]) || s[p-1] == '.' || s[p-1] == '-' || s[p-1] == '/') {
		return start
	}
	return p
}

func digitsOf(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// reservedPhone reports whether the digits are in the fictional 555-01xx
// range reserved for use in media (NANP, with or without the country code).
func reservedPhone(digits string) bool {
	if len(digits) == 11 && digits[0] == '1' {
		digits = digits[1:]
	}
	return len(digits) == 10 && digits[3:6] == "555" && digits[6:8] == "01"
}

func redactEmail(m string) string {
	at := strings.LastIndex(m, "@")
	local, domain := m[:at], m[at:]
	if len(local) > 2 {
		local = local[:2]
	}
	return local + "***" + domain
}

func redactPhone(m string) string {
	d := digitsOf(m)
	if len(d) > 2 {
		d = d[len(d)-2:]
	}
	prefix := ""
	if strings.HasPrefix(m, "+") {
		prefix = "+"
	}
	return prefix + "***" + d
}

// ScanText scans one file's content.
func ScanText(file, text string, allow *Allowlist) []Finding {
	var out []Finding
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		for _, loc := range reEmail.FindAllStringIndex(line, -1) {
			m := line[loc[0]:loc[1]]
			at := strings.LastIndex(m, "@")
			if reservedDomain(m[at+1:]) || allow.Allowed(file, m) {
				continue
			}
			out = append(out, Finding{file, n, "email", redactEmail(m), m})
		}
		out = append(out, scanPhones(file, n, line, allow)...)
		for _, loc := range reKey.FindAllStringIndex(line, -1) {
			m := line[loc[0]:loc[1]]
			if allow.Allowed(file, m) {
				continue
			}
			out = append(out, Finding{file, n, "private-key", "-----BEGIN [redacted] PRIVATE KEY-----", m})
		}
	}
	return out
}

func scanPhones(file string, n int, line string, allow *Allowlist) []Finding {
	var out []Finding
	seen := map[int]bool{}
	for _, re := range []*regexp.Regexp{reE164, reUS} {
		for _, loc := range re.FindAllStringIndex(line, -1) {
			start := loc[0]
			if re == reUS {
				start = skipCountryPrefix(line, start)
			}
			if seen[loc[0]] || !phoneBounded(line, start, loc[1]) {
				continue
			}
			seen[loc[0]] = true
			m := line[loc[0]:loc[1]]
			d := digitsOf(m)
			if reservedPhone(d) || allow.Allowed(file, m, "+"+d, d) {
				continue
			}
			out = append(out, Finding{file, n, "phone", redactPhone(m), m})
		}
	}
	return out
}

// ---- file collection ----

type Owned struct {
	Upstream string   `json:"upstream"`
	Packages []string `json:"packages"`
	Files    []string `json:"files"`
}

func LoadOwned(p string) (*Owned, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var o Owned
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("owned: %w", err)
	}
	return &o, nil
}

func hasNonTestGo(dir string) bool {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			return true
		}
	}
	return false
}

// OwnedFiles lists the files to scan under root, sorted. Packages are walked
// recursively, but a subdirectory that holds non-test Go code of its own is
// only entered when it is itself a listed package: it may be shared code.
func OwnedFiles(root string, o *Owned) ([]string, error) {
	listed := map[string]bool{}
	for _, p := range o.Packages {
		listed[filepath.ToSlash(filepath.Clean(p))] = true
	}
	set := map[string]bool{}
	for _, f := range o.Files {
		set[filepath.ToSlash(filepath.Clean(f))] = true
	}
	for _, p := range o.Packages {
		base := filepath.Join(root, p)
		err := filepath.WalkDir(base, func(fp string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, fp)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				if rel != filepath.ToSlash(filepath.Clean(p)) && !listed[rel] && hasNonTestGo(fp) {
					return filepath.SkipDir
				}
				return nil
			}
			set[rel] = true
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	files := make([]string, 0, len(set))
	for f := range set {
		files = append(files, f)
	}
	sort.Strings(files)
	return files, nil
}

const maxFileSize = 4 << 20

// ScanFile reads and scans one file, skipping binary or oversized files.
func ScanFile(root, rel string, allow *Allowlist) ([]Finding, error) {
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize || bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return nil, nil
	}
	return ScanText(rel, string(data), allow), nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("piiscan", flag.ContinueOnError)
	fl.SetOutput(stderr)
	allowPath := fl.String("allow", "", "allowlist JSON file")
	ownedPath := fl.String("owned", "", "owned-paths JSON file (scanned when no files are given)")
	if err := fl.Parse(args); err != nil {
		return 2
	}

	var allow *Allowlist
	if *allowPath != "" {
		a, err := LoadAllowlist(*allowPath)
		if err != nil {
			fmt.Fprintln(stderr, "piiscan:", err)
			return 2
		}
		allow = a
	}

	files := fl.Args()
	if len(files) == 0 {
		if *ownedPath == "" {
			fmt.Fprintln(stderr, "piiscan: give files, or -owned to scan the owned code")
			return 2
		}
		o, err := LoadOwned(*ownedPath)
		if err != nil {
			fmt.Fprintln(stderr, "piiscan:", err)
			return 2
		}
		if files, err = OwnedFiles(".", o); err != nil {
			fmt.Fprintln(stderr, "piiscan:", err)
			return 2
		}
	}

	var findings []Finding
	for _, f := range files {
		ff, err := ScanFile(".", f, allow)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "piiscan: %s: not found, skipped\n", f)
				continue
			}
			fmt.Fprintln(stderr, "piiscan:", err)
			return 2
		}
		findings = append(findings, ff...)
	}
	for _, f := range findings {
		fmt.Fprintln(stdout, f)
	}
	fmt.Fprintf(stdout, "piiscan: scanned %d file(s), %d finding(s)\n", len(files), len(findings))
	if len(findings) > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
