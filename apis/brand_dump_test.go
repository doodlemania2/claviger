package apis_test

import (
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

// TestDumpHostedPagesForBrandCheck writes the pages the server renders itself,
// and every stylesheet and font they link (fetched from the running routes, so
// the bytes are the ones served), into $BRAND_DUMP_DIR. scripts/check-brand-hosted.sh
// runs it, then runs the fleet brand checker on the directory. It does nothing
// when the variable is unset.
func TestDumpHostedPagesForBrandCheck(t *testing.T) {
	dir := os.Getenv("BRAND_DUMP_DIR")
	if dir == "" {
		t.Skip("BRAND_DUMP_DIR is not set")
	}

	app := invFactory(t)
	defer app.Cleanup()

	// the shipped default app name, which pages show as "Claviger"
	app.Settings().Meta.AppName = "Acme"
	orgMust(t, app.Save(app.Settings()))

	write := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
		orgMust(t, os.MkdirAll(filepath.Dir(p), 0o755))
		orgMust(t, os.WriteFile(p, []byte(body), 0o644))
	}

	fetched := map[string]bool{}

	fetch := func(url string) string {
		body, res := servePage(t, app, url)
		if res.StatusCode != 200 {
			t.Fatalf("%s: status %d", url, res.StatusCode)
		}

		write(strings.SplitN(url, "?", 2)[0], body)

		return body
	}

	for file, url := range map[string]string{
		"passkeys.html":             "/passkeys",
		"orgs_admin.html":           "/orgs/parish-1",
		"orgs_invite_signup.html":   "/orgs/invite/" + invTokenNewbie,
		"orgs_notfound.html":        "/orgs/@",
		"account_verify.html":       "/auth/confirm-verification/not-a-token",
		"account_reset.html":        "/auth/confirm-password-reset/not-a-token",
		"account_email_change.html": "/auth/confirm-email-change/not-a-token",
		"oauth2_done.html":          "/api/oauth2-done?r=success",
	} {
		body, _ := servePage(t, app, url)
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

	// the stylesheets of pages the shell above cannot reach without a data fixture
	for _, url := range []string{"/orgs/assets/certificate.css", "/orgs/assets/vault.css"} {
		fetch(url)
	}

	for _, l := range []string{"Newsreader", "PublicSans", "JetBrainsMono"} {
		fetch("/api/assets/fonts/LICENSE-" + l + ".txt")
	}
}
