package apis_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// Fork-local: the Claviger favicon is served under /api/assets/ (never the site
// root, which belongs to the operator's pb_public) and every hosted page links
// it instead of the blank "data:," icon.
func TestFaviconRoutes(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	for path, want := range map[string]string{
		"/api/assets/favicon.svg":          "image/svg+xml",
		"/api/assets/favicon.ico":          "image/x-icon",
		"/api/assets/apple-touch-icon.png": "image/png",
	} {
		body, res := servePage(t, app, path)
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", path, res.StatusCode)
		}

		if got := res.Header.Get("Content-Type"); got != want {
			t.Errorf("%s: Content-Type %q, want %q", path, got, want)
		}

		if body == "" {
			t.Errorf("%s: empty body", path)
		}

		if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options %q, want nosniff", path, got)
		}

		if got := res.Header.Get("Cache-Control"); got != "public, max-age=300" {
			t.Errorf("%s: Cache-Control %q, want the short cache without v", path, got)
		}

		_, res = servePage(t, app, path+"?v="+apis.AssetHash(body))
		if got := res.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("%s: Cache-Control %q with the right v, want immutable", path, got)
		}

		_, res = servePage(t, app, path+"?v=stale")
		if got := res.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q with a wrong v, want no-store", path, got)
		}
	}

	// white-label: the root belongs to the operator's pb_public, never to the binary
	for _, root := range []string{"/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"} {
		if _, res := servePage(t, app, root); res.StatusCode != 404 {
			t.Errorf("%s: status %d, want 404 (the binary must not own the root)", root, res.StatusCode)
		}
	}
}

func TestHostedPagesLinkTheFavicon(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	for _, page := range []string{"/passkeys", "/orgs/parish-1", "/api/oauth2-done?r=success"} {
		html, res := servePage(t, app, page)
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", page, res.StatusCode)
		}

		if strings.Contains(html, `href="data:,"`) {
			t.Errorf("%s still has the blank data: icon", page)
		}

		for _, want := range []string{
			`rel="icon" type="image/svg+xml" href="/api/assets/favicon.svg?v=`,
			`rel="icon" sizes="32x32" href="/api/assets/favicon.ico?v=`,
			`rel="apple-touch-icon" href="/api/assets/apple-touch-icon.png?v=`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: missing %s", page, want)
			}
		}
	}
}
