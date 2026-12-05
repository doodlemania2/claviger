package oidc_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// Fork-local (#189): the hosted pages reference their scripts and styles with a
// content hash, and only a request for the current hash is cached for a year.

func TestHostedPagesVersionTheirAssets(t *testing.T) {
	e := newEnv(t)
	b := e.browser()

	fetch := func(path string) (string, string) {
		rec := b.do("GET", path, nil, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}

		return rec.Body.String(), rec.Header().Get("Cache-Control")
	}

	loginBody, _ := fetch("/oidc/assets/login.js")
	cssBody, _ := fetch("/oidc/assets/oidc.css")
	loginHash := apis.AssetHash(loginBody)
	cssHash := apis.AssetHash(cssBody)

	// the login page of the authorize flow
	clientID, _ := e.createClient(map[string]any{"public": true, "name": "Third Party App"})
	reqID, _ := b.startAuthorize(clientID, authOpts{})
	login := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil).Body.String()

	for _, want := range []string{`src="/oidc/assets/login.js?v=` + loginHash + `"`, `href="/oidc/assets/oidc.css?v=` + cssHash + `"`} {
		if !strings.Contains(login, want) {
			t.Fatalf("the login page must reference %q:\n%s", want, login)
		}
	}

	// the device sign-in page
	devID, devSecret := deviceClient(e, map[string]any{"public": true})
	d := e.mustDeviceStart(devID, devSecret, "openid")
	db := e.browser()
	ref, _ := db.enterCode(d.userCode)
	device := db.do("GET", "/oidc/device/verify?ref="+url.QueryEscape(ref), nil, nil).Body.String()

	if !strings.Contains(device, `src="/oidc/assets/login.js?v=`+loginHash+`"`) {
		t.Fatalf("the device page must reference the versioned login script:\n%s", device)
	}

	cases := map[string]string{
		"/oidc/assets/login.js?v=" + loginHash: "public, max-age=31536000, immutable",
		"/oidc/assets/login.js?v=stale":        "public, max-age=300",
		"/oidc/assets/login.js":                "public, max-age=300",
		"/oidc/assets/oidc.css?v=" + cssHash:   "public, max-age=31536000, immutable",
		// another asset's version is not this asset's version
		"/oidc/assets/oidc.css?v=" + loginHash: "public, max-age=300",
	}

	for path, want := range cases {
		if _, got := fetch(path); got != want {
			t.Fatalf("%s: Cache-Control %q, want %q", path, got, want)
		}
	}
}
