package apis_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/sso/samltest"
	"github.com/doodlemania2/claviger/tools/security"
)

const demandingPage = "/oidc/login?request=abc" // what ssoEnv.signIn and samlEnv.start return to

func (e *ssoEnv) demand(maxAge time.Duration) {
	apis.SetFreshSignInResolver(e.app, func(returnTo string) *apis.FreshSignInDemand {
		if returnTo != demandingPage {
			return nil
		}

		return &apis.FreshSignInDemand{Key: "request-key", MaxAge: maxAge}
	})
}

// freshFor is the proof in the token that the code of the return page buys.
func (e *ssoEnv) freshFor(b *ssoBrowser, back *url.URL) any {
	e.t.Helper()

	out := e.must(b.do(http.MethodPost, "/api/sso/exchange", `{"code":"`+back.Query().Get("sso_code")+`"}`, nil), 200)

	claims, err := security.ParseUnverifiedJWT(out["token"].(string))
	if err != nil {
		e.t.Fatal(err)
	}

	return claims["freshFor"]
}

func TestSSOFreshSignInOIDC(t *testing.T) {
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})
	start := "/api/sso/start?connection=" + connID + "&returnTo=" + url.QueryEscape(demandingPage)
	ago := func(d time.Duration) any { return time.Now().Add(-d).Unix() }

	for _, c := range []struct {
		name     string
		demanded bool
		maxAge   time.Duration
		authTime any
		ok       bool
	}{
		{"ordinary, live session", false, 0, ago(time.Hour), true},
		{"ordinary, does not say", false, 0, nil, true},
		{"signed in again", true, 0, ago(0), true},
		{"live session", true, 0, ago(time.Hour), false},
		{"does not say", true, 0, nil, false},
		{"within max_age", true, 2 * time.Hour, ago(time.Hour), true},
		{"older than max_age", true, 30 * time.Minute, ago(time.Hour), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.demanded {
				env.demand(c.maxAge)
			} else {
				apis.SetFreshSignInResolver(env.app, nil)
			}

			b := env.browser()

			loc, _ := url.Parse(b.do(http.MethodGet, start, "", nil).Header().Get("Location"))
			if q := loc.Query(); (q.Get("prompt") == "login" && q.Get("max_age") == "0") != c.demanded || q.Has("prompt") != c.demanded {
				t.Fatalf("asked with %v", q)
			}

			back := env.signIn(b, connID, idClaims("sub-1", "sam@"+ssoDomain, true, map[string]any{"auth_time": c.authTime}))
			if !c.ok {
				if back.Query().Get("sso_error") != "not_fresh" || back.Query().Has("sso_code") {
					t.Fatalf("expected a refusal: %s", back)
				}

				return
			}

			want := any(nil)
			if c.demanded {
				want = "request-key"
			}

			if got := env.freshFor(b, back); got != want {
				t.Fatalf("proof %v, want %v", got, want)
			}
		})
	}
}

func TestSSOFreshSignInSAML(t *testing.T) {
	env := newSAMLEnv(t)
	connID := env.setupSAML(samlSetup{Enabled: true, Authoritative: true})

	signIn := func(at time.Time) (*samltest.Request, *ssoBrowser, *url.URL) {
		b := env.browser()
		req, _ := env.start(b, connID)

		return req, b, env.acs(b, req.RelayState, env.saml.Response(t, req, samltest.Options{Email: "sam@" + ssoDomain, AuthnInstant: at}))
	}

	if req, _, back := signIn(time.Now().Add(-time.Hour)); req.ForceAuthn || back.Query().Get("sso_code") == "" {
		t.Fatalf("an ordinary sign-in changed: %v %s", req.ForceAuthn, back)
	}

	env.demand(0)

	if req, _, back := signIn(time.Now().Add(-time.Hour)); !req.ForceAuthn || back.Query().Get("sso_error") != "not_fresh" {
		t.Fatalf("a live session: ForceAuthn %v, %s", req.ForceAuthn, back)
	}

	_, b, back := signIn(time.Now())
	if back.Query().Get("sso_code") == "" || env.freshFor(b, back) != "request-key" {
		t.Fatalf("a new sign-in: %s", back)
	}
}

func TestFreshSignInKindOfAnIssuer(t *testing.T) {
	t.Parallel()

	for issuer, want := range map[string]string{
		"https://login.microsoftonline.com/tenant/v2.0":     `{"prompt":["login"]}`,
		"https://login.microsoftonline.us/tenant/v2.0":      `{"prompt":["login"]}`,
		"https://accounts.google.com":                       `{"prompt":["select_account"]}`,
		"https://idp.example.org":                           `{"max_age":["0"],"prompt":["login"]}`,
		"https://login.microsoftonline.com.evil.example":    `{"max_age":["0"],"prompt":["login"]}`,
		"https://idp.example.org/login.microsoftonline.com": `{"max_age":["0"],"prompt":["login"]}`,
	} {
		if raw, _ := json.Marshal(apis.FreshSignInParams(issuer)); strings.TrimSpace(string(raw)) != want {
			t.Errorf("%s: %s", issuer, raw)
		}
	}
}
