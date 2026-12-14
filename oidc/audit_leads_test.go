package oidc_test

import (
	"net/url"
	"strings"
	"testing"
)

// introspectAs introspects token with the given client's credentials.
func (e *env) introspectAs(clientID, secret, token string) map[string]any {
	e.t.Helper()

	form := url.Values{"token": {token}}
	rec := e.browser().do("POST", "/oidc/oauth/introspect", map[string]string{
		"Content-Type":  "application/x-www-form-urlencoded",
		"Authorization": "Basic " + basic(clientID, secret),
	}, strings.NewReader(form.Encode()))

	if rec.Code != 200 {
		e.t.Fatalf("introspect: %d %s", rec.Code, rec.Body.String())
	}

	out := map[string]any{}
	_ = jsonUnmarshal(rec.Body.Bytes(), &out)

	return out
}

// TestIntrospectionBindsToTheCallingClient is the regression test for audit
// lead U2: a confidential client must not learn that another client's token
// is active, and the owner's answer names its audience.
func TestIntrospectionBindsToTheCallingClient(t *testing.T) {
	e := newEnv(t)
	aID, aSecret := e.createClient(map[string]any{"firstParty": true, "name": "A"})
	bID, bSecret := e.createClient(map[string]any{"firstParty": true, "name": "B"})

	tok := e.mustExchange(aID, aSecret, e.browser().login(aID, authOpts{}))
	access := tok["access_token"].(string)

	scenarios := []struct {
		name         string
		clientID     string
		secret       string
		wantActive   bool
		wantAudience string
	}{
		{"issuing client", aID, aSecret, true, aID},
		{"another confidential client", bID, bSecret, false, ""},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			out := e.introspectAs(s.clientID, s.secret, access)

			if (out["active"] == true) != s.wantActive {
				t.Fatalf("active = %v, want %v: %v", out["active"], s.wantActive, out)
			}

			if !s.wantActive {
				if _, leaked := out["sub"]; leaked {
					t.Fatalf("inactive answer leaks claims: %v", out)
				}

				return
			}

			aud, _ := out["aud"].([]any)
			if len(aud) != 1 || aud[0] != s.wantAudience {
				t.Fatalf("aud = %v, want [%s]", out["aud"], s.wantAudience)
			}
		})
	}
}

// TestProviderCORSIsNeverCredentialed is the regression test for audit lead
// U3: the library's default policy echoed any Origin with
// Access-Control-Allow-Credentials: true, so a same-site page could read
// cookie-authenticated provider responses. Nothing on /oidc needs a
// credentialed cross-origin read (browser clients send bearer tokens and form
// posts), so the provider must never allow credentials.
func TestProviderCORSIsNeverCredentialed(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	tok := e.mustExchange(clientID, "", e.browser().login(clientID, authOpts{}))

	const evil = "https://evil.example.test"

	scenarios := []struct {
		name   string
		method string
		path   string
		header map[string]string
	}{
		{"userinfo", "GET", "/oidc/userinfo", map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}},
		{"userinfo preflight", "OPTIONS", "/oidc/userinfo", map[string]string{"Access-Control-Request-Method": "GET"}},
		{"token preflight", "OPTIONS", "/oidc/oauth/token", map[string]string{"Access-Control-Request-Method": "POST"}},
		{"callback", "GET", "/oidc/authorize/callback?id=nope", nil},
		{"callback preflight", "OPTIONS", "/oidc/authorize/callback?id=nope", map[string]string{"Access-Control-Request-Method": "GET"}},
		{"discovery", "GET", "/oidc/.well-known/openid-configuration", nil},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			h := map[string]string{"Origin": evil}
			for k, v := range s.header {
				h[k] = v
			}

			rec := e.browser().do(s.method, s.path, h, nil)

			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got == "true" {
				t.Fatalf("%s %s allows credentials (status %d)", s.method, s.path, rec.Code)
			}

			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" && got != "*" {
				t.Fatalf("%s %s echoes the origin: %q", s.method, s.path, got)
			}
		})
	}
}
