package apis_test

import (
	"regexp"
	"strings"
	"testing"
)

var brandLinkRe = regexp.MustCompile(`<link rel="stylesheet" href="(/api/assets/brand\.css\?v=[0-9a-f]{12})">`)

func TestBrandAssetsAreServedAndLinked(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	page, res := servePage(t, app, "/passkeys")

	m := brandLinkRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the page does not link the brand stylesheet")
	}

	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self';") {
		t.Fatalf("CSP lacks font-src 'self': %s", csp)
	}

	css, res := servePage(t, app, m[1])
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("brand.css: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}

	if !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("a versioned brand.css must be immutable, got %q", res.Header.Get("Cache-Control"))
	}

	fonts := regexp.MustCompile(`url\("(/api/assets/fonts/[a-z-]+\.woff2\?v=[0-9a-f]{12})"\)`).FindAllStringSubmatch(css, -1)
	if len(fonts) != 3 {
		t.Fatalf("want three versioned font URLs in brand.css, got %d", len(fonts))
	}

	for _, f := range fonts {
		body, res := servePage(t, app, f[1])
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "font/woff2" || !strings.HasPrefix(body, "wOF2") {
			t.Fatalf("%s: %d %s", f[1], res.StatusCode, res.Header.Get("Content-Type"))
		}

		if !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
			t.Fatalf("%s is not immutable: %q", f[1], res.Header.Get("Cache-Control"))
		}
	}

	if _, res := servePage(t, app, "/api/assets/fonts/not-a-font.woff2"); res.StatusCode != 404 {
		t.Fatalf("unknown font: %d", res.StatusCode)
	}

	for _, p := range []string{"/api/assets/fonts/..%2f..%2fgo.mod", "/api/assets/fonts/%2e%2e%2fgo.mod", "/api/assets/fonts/..%2fbrand.css"} {
		if _, res := servePage(t, app, p); res.StatusCode != 404 {
			t.Fatalf("encoded traversal %s: %d", p, res.StatusCode)
		}
	}

	lic, res := servePage(t, app, "/api/assets/fonts/LICENSE-Newsreader.txt")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") || !strings.Contains(lic, "SIL OPEN FONT LICENSE") {
		t.Fatalf("licence: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}
