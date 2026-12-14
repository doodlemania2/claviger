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
