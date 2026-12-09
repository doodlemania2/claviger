package oidc_test

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	dumpLinkRe = regexp.MustCompile(`<link rel="stylesheet" href="([^"]+)"`)
	dumpFontRe = regexp.MustCompile(`url\("([^"]+\.woff2[^"]*)"\)`)
)

// TestDumpHostedPagesForBrandCheck writes the sign-in, consent, device and error
// pages, and every stylesheet and font they link, into $BRAND_DUMP_DIR for
// scripts/check-brand-hosted.sh. It does nothing when the variable is unset.
func TestDumpHostedPagesForBrandCheck(t *testing.T) {
	dir := os.Getenv("BRAND_DUMP_DIR")
	if dir == "" {
		t.Skip("BRAND_DUMP_DIR is not set")
	}

	e := newEnv(t)
	// the shipped default app name, which pages show as "Claviger"
	e.app.Settings().Meta.AppName = "Acme"
	if err := e.app.Save(e.app.Settings()); err != nil {
		t.Fatal(err)
	}
	thirdParty, _ := e.createClient(map[string]any{"public": true, "name": "Third Party App"})
	b := e.browser()

	write := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	fetched := map[string]bool{}

	fetch := func(path string) string {
		rec := b.do("GET", path, nil, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", path, rec.Code)
		}

		write(strings.SplitN(path, "?", 2)[0], rec.Body.String())

		return rec.Body.String()
	}

	page := func(file, body string) {
		write(file, body)

		for _, m := range dumpLinkRe.FindAllStringSubmatch(body, -1) {
			if !fetched[m[1]] {
				fetched[m[1]] = true

				css := fetch(m[1])

				for _, f := range dumpFontRe.FindAllStringSubmatch(css, -1) {
					fetch(f[1])
				}
			}
		}
	}

	reqID, _ := b.startAuthorize(thirdParty, authOpts{})
	page("oidc_login.html", b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil).Body.String())

	token := b.signInToken(reqID)
	if status, out := b.finish(reqID, token); status == 200 {
		page("oidc_consent.html", b.do("GET", out["redirect"].(string), nil, nil).Body.String())
	} else {
		t.Fatalf("finish: %d %v", status, out)
	}

	page("oidc_logged_out.html", e.browser().do("GET", "/oidc/logged-out", nil, nil).Body.String())
	page("oidc_error.html", e.browser().do("GET", "/oidc/login?authRequestID=nope", nil, nil).Body.String())
	page("oidc_device.html", e.browser().do("GET", "/oidc/device", nil, nil).Body.String())
}
