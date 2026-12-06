package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// Fork-local (Claviger #86, 86-6 stage 2): the hosted vault page.

func TestPastoralVaultPage(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	body, res := servePage(t, app, "/pastoral-vault/parish-1")
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}

	strictPage(t, res, body)

	for _, want := range []string{
		`data-page="vault"`, `data-slug="parish-1"`, `data-collection="users"`, `id="rkCode"`, `id="noteForm"`, `id="signin"`,
		`/orgs/assets/vault.js?v=`, `/orgs/assets/vault.css?v=`, `lang="en"`, `id="i18n"`, `class="skip"`, `id="a11yToggle"`,
		"js.vault.recoveryMismatch", "js.vault.prfNoSupport",
		// the owner's wording, word for word
		"The vault defends against the host reading stored notes, a stolen backup and a database dump; it does not defend against a host that changes the page&#39;s code.",
		"lose both", "Break-glass access is disabled for vault notes.", "Nobody can restore them",
	} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(want)) {
			t.Errorf("page lacks %q", want)
		}
	}

	// a shell: it carries nothing of anyone's
	for _, bad := range []string{"clv1.", "recoveryWrap", "prfWrap"} {
		if strings.Contains(body, bad) {
			t.Errorf("page leaks %q", bad)
		}
	}

	if ar, _ := servePage(t, app, "/pastoral-vault/parish-1?lang=ar"); !strings.Contains(ar, `dir="rtl"`) {
		t.Error("Arabic page is not right-to-left")
	}

	if _, r := servePage(t, app, "/pastoral-vault/Not%20A%20Slug"); r.StatusCode != http.StatusNotFound {
		t.Errorf("a bad slug: %d", r.StatusCode)
	}
}

func TestPastoralVaultAssets(t *testing.T) {
	t.Parallel()

	app := invFactory(t)
	defer app.Cleanup()

	html, _ := servePage(t, app, "/pastoral-vault/parish-1")

	// every asset the page names is versioned by the hash of the bytes served,
	// and answers with the three Cache-Control cases
	seen := 0

	for _, m := range versionedRefRe.FindAllStringSubmatch(html, -1) {
		url, hash := m[1], m[2]
		if !strings.Contains(url, "vault") {
			continue
		}

		seen++

		body, res := servePage(t, app, url)
		if res.StatusCode != http.StatusOK || apis.AssetHash(body) != hash {
			t.Errorf("%s: %d, hash %s", url, res.StatusCode, apis.AssetHash(body))
		}

		if cc := res.Header.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
			t.Errorf("%s: Cache-Control %q", url, cc)
		}

		if _, r := servePage(t, app, url[:strings.Index(url, "?")]+"?v=stale"); r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: a stale version must not be cached", url)
		}
	}

	if seen != 2 {
		t.Fatalf("the page names %d vault assets, want the script and the stylesheet", seen)
	}

	js, _ := servePage(t, app, versionedURL(t, html, "vault.js"))

	// the script imports its helpers by versioned URL: a change to the crypto module changes the script's hash
	for _, want := range []string{`/orgs/assets/auth.js?v=`, `/orgs/assets/vaultcrypto.js?v=`, `/api/passkeys-client.js?v=`} {
		if !strings.Contains(js, want) {
			t.Errorf("vault.js does not import %s", want)
		}
	}

	crypto, res := servePage(t, app, versionedURL(t, js, "vaultcrypto.js"))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("vaultcrypto.js: %d", res.StatusCode)
	}

	banned := []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "http://", "https://", "localStorage", "console."}

	for name, src := range map[string]string{"vault.js": js, "vaultcrypto.js": crypto} {
		for _, bad := range banned {
			if strings.Contains(src, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}

	// the crypto module is Web Crypto only and never talks to the network
	for _, bad := range []string{"fetch(", "XMLHttpRequest", "sendBeacon", "import("} {
		if strings.Contains(crypto, bad) {
			t.Errorf("vaultcrypto.js contains %q", bad)
		}
	}

	if strings.Contains(crypto, "from \"") {
		t.Error("vaultcrypto.js imports nothing: no third-party crypto library")
	}

	for _, want := range []string{"crypto.subtle", "AES-GCM", "HKDF", "SHA-256"} {
		if !strings.Contains(crypto, want) {
			t.Errorf("vaultcrypto.js lacks %q", want)
		}
	}

	// secrets are never put into a request body by the page: the wire carries wraps and envelopes only
	for _, bad := range []string{"state.rk", "state.vk,", "output,", "typed,"} {
		for _, call := range strings.Split(js, "api(")[1:] {
			if i := strings.Index(call, ")"); i > 0 && strings.Contains(call[:i], bad) {
				t.Errorf("an api() call carries %q", bad)
			}
		}
	}
}

// versionedURL finds the versioned URL of the named asset in a page or script.
func versionedURL(t *testing.T, src, name string) string {
	t.Helper()

	i := strings.Index(src, name+"?v=")
	if i < 0 {
		t.Fatalf("no versioned %s", name)
	}

	start := strings.LastIndexAny(src[:i], "\"'") + 1
	end := i + len(name) + 3 + 12

	return src[start:end]
}
