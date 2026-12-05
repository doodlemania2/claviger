package apis_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

var versionedRefRe = regexp.MustCompile(`(?:src|href)="(/[^"?]+\?v=([0-9a-f]{12}))"`)

// Fork-local (#194): every hosted page references its assets as ?v=<hash of the
// bytes the server returns for that URL>, and the asset answers with the three
// Cache-Control cases.
func TestHostedAssetsAreVersioned(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	pages := map[string][]string{
		"/orgs/parish-1": {
			"/orgs/assets/hosted.css", "/orgs/assets/admin.js", "/a11y/a11y-mode.css", "/a11y/a11y-mode.js",
		},
		"/passkeys": {
			"/passkeys/assets/passkeys-page.css", "/passkeys/assets/passkeys-page.js", "/a11y/a11y-mode.css", "/a11y/a11y-mode.js",
		},
		"/api/oauth2-done?r=success": {"/api/oauth2-done.js"},
	}

	for page, want := range pages {
		html, _ := servePage(t, app, page)

		found := map[string]bool{}

		for _, m := range versionedRefRe.FindAllStringSubmatch(html, -1) {
			url, hash := m[1], m[2]
			found[url[:strings.Index(url, "?")]] = true

			body, res := servePage(t, app, url)
			if res.StatusCode != 200 {
				t.Fatalf("%s: %s status %d", page, url, res.StatusCode)
			}

			if got := apis.AssetHash(body); got != hash {
				t.Errorf("%s: %s references v=%s but the served bytes hash to %s", page, url, hash, got)
			}

			if cc := res.Header.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
				t.Errorf("%s: matching v got Cache-Control %q", url, cc)
			}

			bare := url[:strings.Index(url, "?")]

			if _, r := servePage(t, app, bare+"?v=stale"); r.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: stale v got %q", bare, r.Header.Get("Cache-Control"))
			}

			bareBody, r := servePage(t, app, bare)
			if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "public, max-age=300" || bareBody != body {
				t.Errorf("%s: the bare URL must keep working with the short TTL, got %d %q", bare, r.StatusCode, r.Header.Get("Cache-Control"))
			}

			if r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("Content-Type") == "" {
				t.Errorf("%s: missing Content-Type or nosniff", bare)
			}
		}

		for _, w := range want {
			if !found[w] {
				t.Errorf("%s does not reference a versioned %s", page, w)
			}
		}
	}
}

// The module scripts import auth.js and the passkeys client: the specifiers are
// rewritten to versioned URLs, and each script is hashed after the rewrite.
func TestHostedModuleImportsAreRewritten(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	client, _ := servePage(t, app, "/api/passkeys-client.js")
	clientURL := apis.PasskeysClientURL()

	if !strings.HasSuffix(clientURL, "?v="+apis.AssetHash(client)) {
		t.Fatalf("client URL %s does not match the served client", clientURL)
	}

	auth, _ := servePage(t, app, "/orgs/assets/auth.js")
	if !strings.Contains(auth, `from "`+clientURL+`"`) {
		t.Fatalf("auth.js must import the versioned client")
	}

	authURL := "/orgs/assets/auth.js?v=" + apis.AssetHash(auth)

	for _, name := range []string{"admin.js", "invite.js", "registers.js", "recovery.js", "recoverystaff.js", "consents.js", "credentials.js", "households.js"} {
		js, _ := servePage(t, app, "/orgs/assets/"+name)

		if strings.Contains(js, `"/orgs/assets/auth.js"`) || strings.Contains(js, `"/api/passkeys-client.js"`) {
			t.Errorf("%s still has a bare import", name)
		}

		if !strings.Contains(js, `from "`+authURL+`"`) {
			t.Errorf("%s does not import the versioned auth.js %s", name, authURL)
		}

		if strings.Contains(js, "passkeys-client.js") && !strings.Contains(js, `from "`+clientURL+`"`) {
			t.Errorf("%s does not import the versioned client", name)
		}
	}

	page, _ := servePage(t, app, "/passkeys/assets/passkeys-page.js")
	if !strings.Contains(page, `from "`+clientURL+`"`) {
		t.Error("passkeys-page.js must import the versioned client")
	}

	// the page references the hash of the rewritten bytes, not of the embedded file
	html, _ := servePage(t, app, "/passkeys")
	if !strings.Contains(html, "/passkeys/assets/passkeys-page.js?v="+apis.AssetHash(page)) {
		t.Error("the page must reference the hash of the rewritten passkeys-page.js")
	}
}
