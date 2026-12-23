package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/golang-jwt/jwt/v5"
)

// stubProvider is a sign-in provider with a live session: whoever opens it is
// signed in, and claims says what its ID token tells about that.
type stubProvider struct {
	srv    *httptest.Server
	claims jwt.MapClaims // of the next ID token; nil: the answer has none
}

func newStubProvider(t *testing.T) *stubProvider {
	t.Helper()

	p := &stubProvider{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{
			"id": "stub-1", "displayName": "Pat", "mail": testEmail, // Microsoft Graph
			"sub": "stub-1", "name": "Pat", "email": testEmail, "email_verified": true,
		}

		if strings.HasSuffix(r.URL.Path, "/token") {
			out = map[string]any{"access_token": "abc", "token_type": "Bearer", "expires_in": 3600}

			if p.claims != nil {
				p.claims["iat"], p.claims["exp"] = time.Now().Unix(), time.Now().Add(time.Hour).Unix()
				out["id_token"], _ = jwt.NewWithClaims(jwt.SigningMethodHS256, p.claims).SignedString([]byte("stub"))
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(p.srv.Close)

	return p
}

func (p *stubProvider) config(name string, extra map[string]any) core.OAuth2ProviderConfig {
	return core.OAuth2ProviderConfig{
		Name: name, ClientId: "123", ClientSecret: "456", Extra: extra,
		AuthURL: p.srv.URL + "/tenant-1/authorize", TokenURL: p.srv.URL + "/tenant-1/token", UserInfoURL: p.srv.URL + "/me",
	}
}

func newProviderEnv(t *testing.T, providers ...core.OAuth2ProviderConfig) (*env, string) {
	t.Helper()

	e := newEnv(t)

	users, err := e.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.OAuth2.Enabled = true
	users.OAuth2.Providers = providers

	if err := e.app.Save(users); err != nil {
		t.Fatal(err)
	}

	client, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	return e, client
}

// trip is one "Continue with ..." the way the hosted page does it.
type trip struct {
	b        *browser
	provider string
	reqID    string
	returnTo string // the page the script claims to be on; empty: the real one
	link     string

	sent    url.Values // what the provider was asked
	code    string
	verify  string
	started map[string]any
}

func (b *browser) newTrip(client, provider string, extra url.Values) *trip {
	b.env.t.Helper()

	reqID, _ := b.startAuthorize(client, authOpts{extra: extra})
	if rec := b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil); rec.Code != 200 {
		b.env.t.Fatalf("login page: %d", rec.Code)
	}

	return &trip{b: b, provider: provider, reqID: reqID}
}

var stateParam = regexp.MustCompile(`([?&])state=[^&]*`)

// leave presses the button and returns the address the browser goes to.
func (tr *trip) leave() string {
	t := tr.b.env.t
	t.Helper()

	_, methods := tr.b.json("GET", "/api/collections/users/auth-methods", nil, nil)

	var info map[string]any

	for _, p := range methods["oauth2"].(map[string]any)["providers"].([]any) {
		if p.(map[string]any)["name"] == tr.provider {
			info = p.(map[string]any)
		}
	}

	tr.verify, _ = info["codeVerifier"].(string)

	status, out := tr.b.json("POST", "/api/oauth2-same-window/start", map[string]any{
		"collection": "users", "provider": tr.provider, "codeVerifier": tr.verify,
		"returnTo": firstNonEmpty(tr.returnTo, "/oidc/login?authRequestID="+tr.reqID), "linkToken": tr.link,
	}, nil)
	if status != 200 {
		t.Fatalf("start: %d %v", status, out)
	}

	tr.started = out
	state := out["state"].(string)

	target, _ := out["authURL"].(string)
	if target == "" {
		target = stateParam.ReplaceAllString(info["authURL"].(string), "${1}state="+state)
	}

	u, err := url.Parse(target + url.QueryEscape(appURL+"/api/oauth2-redirect"))
	if err != nil {
		t.Fatal(err)
	}

	tr.sent = u.Query()
	if tr.sent.Get("state") != state || tr.sent.Get("redirect_uri") != appURL+"/api/oauth2-redirect" {
		t.Fatalf("unexpected address: %s", u)
	}

	return u.String()
}

// back returns from the provider and redeems its code.
func (tr *trip) back() (int, map[string]any) {
	t := tr.b.env.t
	t.Helper()

	state := tr.sent.Get("state")
	tr.code = "code-" + state

	if rec := tr.b.do("GET", "/api/oauth2-redirect?state="+state+"&code="+tr.code, nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("redirect: %d %s", rec.Code, rec.Body.String())
	}

	if status, out := tr.b.json("POST", "/api/oauth2-same-window/finish", map[string]any{"state": state}, nil); status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}

	return tr.redeem()
}

func (tr *trip) redeem() (int, map[string]any) {
	return tr.b.json("POST", "/api/collections/users/auth-with-oauth2", map[string]any{
		"provider": tr.provider, "code": tr.code, "codeVerifier": tr.verify, "redirectURL": appURL + "/api/oauth2-redirect",
	}, map[string]string{"Authorization": tr.link})
}

func oauth2Code(out map[string]any) any {
	data, _ := out["data"].(map[string]any)
	info, _ := data["oauth2"].(map[string]any)

	return info["code"]
}

var (
	promptLogin = url.Values{"prompt": {"login"}}
	maxAgeHour  = url.Values{"max_age": {"3600"}}
)

// The providers are asked for a new sign-in when, and only when, the client
// asked for one.
func TestProviderIsAskedForAFreshSignIn(t *testing.T) {
	p := newStubProvider(t)
	apple := p.config("apple", nil)
	e, client := newProviderEnv(t, p.config("microsoft", nil), p.config("google", nil), apple, p.config("oidc", nil), p.config("discord", nil))

	for name, want := range map[string]map[string]string{
		"microsoft": {"prompt": "login"},
		"google":    {"prompt": "select_account", "claims": `{"id_token":{"auth_time":{"essential":true}}}`},
		"apple":     {"response_mode": "form_post"},
		"oidc":      {"prompt": "login", "max_age": "0"},
		"discord":   {},
	} {
		for demand, extra := range map[string]url.Values{"prompt=login": promptLogin, "max_age": maxAgeHour, "none": nil} {
			tr := e.browser().newTrip(client, name, extra)
			tr.leave()

			if extra == nil {
				if _, ok := tr.started["authURL"]; ok || len(tr.started) != 1 {
					t.Errorf("%s: an ordinary sign-in changed: %v", name, tr.started)
				}

				for _, k := range []string{"prompt", "max_age", "claims", "nonce"} {
					if tr.sent.Has(k) {
						t.Errorf("%s: an ordinary sign-in sends %s", name, k)
					}
				}

				continue
			}

			for k, v := range want {
				if tr.sent.Get(k) != v {
					t.Errorf("%s, %s: %s = %q, want %q", name, demand, k, tr.sent.Get(k), v)
				}
			}

			if len(tr.sent.Get("nonce")) < 20 {
				t.Errorf("%s, %s: no nonce", name, demand)
			}

			if name != "apple" && name != "discord" && !strings.Contains(" "+tr.sent.Get("scope")+" ", " openid ") {
				t.Errorf("%s: no ID token without openid: %q", name, tr.sent.Get("scope"))
			}

			if name != "apple" && tr.sent.Get("code_challenge") == "" {
				t.Errorf("%s: PKCE is gone", name)
			}
		}
	}
}

// What the provider says about the sign-in decides, on the server.
func TestProviderSignInMustBeFresh(t *testing.T) {
	p := newStubProvider(t)
	strict := p.config("microsoft", map[string]any{"requireAuthTime": true})
	ago := func(d time.Duration) jwt.MapClaims { return jwt.MapClaims{"auth_time": time.Now().Add(-d).Unix()} }

	for name, c := range map[string]struct {
		provider core.OAuth2ProviderConfig
		demand   url.Values
		claims   jwt.MapClaims
		nonce    string
		ok       bool
	}{
		"microsoft, signed in again":              {p.config("microsoft", nil), promptLogin, ago(0), "", true},
		"microsoft, live session":                 {p.config("microsoft", nil), promptLogin, ago(time.Hour), "", false},
		"microsoft, does not say":                 {p.config("microsoft", nil), promptLogin, jwt.MapClaims{}, "", true},
		"microsoft, does not say but must":        {strict, promptLogin, jwt.MapClaims{}, "", false},
		"microsoft, the ID token was edited away": {p.config("microsoft", nil), promptLogin, nil, "", false},
		"microsoft, the answer to another":        {p.config("microsoft", nil), promptLogin, ago(0), "other", false},
		"google, live session":                    {p.config("google", nil), promptLogin, ago(time.Hour), "", false},
		"google, does not say":                    {p.config("google", nil), promptLogin, jwt.MapClaims{}, "", true},
		"oidc, signed in again":                   {p.config("oidc", nil), promptLogin, ago(0), "", true},
		"oidc, live session":                      {p.config("oidc", nil), promptLogin, ago(time.Hour), "", false},
		"oidc, must say":                          {p.config("oidc", nil), promptLogin, jwt.MapClaims{}, "", false},
		"oidc, within max_age":                    {p.config("oidc", nil), maxAgeHour, ago(30 * time.Minute), "", true},
		"oidc, older than max_age":                {p.config("oidc", nil), maxAgeHour, ago(2 * time.Hour), "", false},
		"plain OAuth2 cannot say":                 {p.config("discord", nil), promptLogin, nil, "", true},
		"ordinary sign-in, live session":          {p.config("microsoft", nil), nil, ago(time.Hour), "", true},
	} {
		t.Run(name, func(t *testing.T) {
			e, client := newProviderEnv(t, c.provider)
			tr := e.browser().newTrip(client, c.provider.Name, c.demand)
			tr.leave()

			p.claims = c.claims
			if c.claims != nil {
				p.claims["nonce"] = firstNonEmpty(c.nonce, tr.sent.Get("nonce"))
			}

			status, out := tr.back()
			if !c.ok {
				if status != http.StatusBadRequest || oauth2Code(out) != "oauth2_not_fresh" {
					t.Fatalf("expected a refusal, got %d %v", status, out)
				}

				return
			}

			if status != 200 {
				t.Fatalf("auth-with-oauth2: %d %v", status, out)
			}

			if status, out := tr.b.finish(tr.reqID, out["token"].(string)); status != 200 {
				t.Fatalf("finish: %d %v", status, out)
			}
		})
	}
}

// The demand belongs to the authorize request on the server: a browser that
// leaves it out of the calls of the page gets a sign-in the request refuses.
func TestFreshSignInDemandCannotBeLeftOut(t *testing.T) {
	p := newStubProvider(t)
	p.claims = jwt.MapClaims{}
	e, client := newProviderEnv(t, p.config("microsoft", nil))

	refused := func(t *testing.T, tr *trip, status int, out map[string]any) {
		t.Helper()

		if status != 200 {
			t.Fatalf("the sign-in itself is an ordinary one: %d %v", status, out)
		}

		if status, out := tr.b.finish(tr.reqID, out["token"].(string)); status != http.StatusUnauthorized {
			t.Fatalf("the request took a sign-in nobody was asked for: %d %v", status, out)
		}
	}

	t.Run("started for another request", func(t *testing.T) {
		b := e.browser()
		ordinary := b.newTrip(client, "microsoft", nil)
		tr := b.newTrip(client, "microsoft", promptLogin)
		tr.returnTo = "/oidc/login?authRequestID=" + ordinary.reqID
		tr.leave()

		status, out := tr.back()
		refused(t, tr, status, out)
	})

	t.Run("started for another request with the same demand", func(t *testing.T) {
		b := e.browser()
		other := b.newTrip(client, "microsoft", promptLogin)
		tr := b.newTrip(client, "microsoft", promptLogin)
		tr.returnTo = "/oidc/login?authRequestID=" + other.reqID
		tr.leave()

		p.claims = jwt.MapClaims{"nonce": tr.sent.Get("nonce")}
		status, out := tr.back()
		refused(t, tr, status, out)
	})

	t.Run("without the page's start call", func(t *testing.T) {
		tr := e.browser().newTrip(client, "microsoft", promptLogin)
		tr.code, tr.verify = "code-direct", "verifier"

		status, out := tr.redeem()
		refused(t, tr, status, out)
	})
}

// Connecting a provider after a password sign-in: the password was the fresh
// sign-in.
func TestFreshSignInWithAPasswordMayLinkAProvider(t *testing.T) {
	p := newStubProvider(t)
	p.claims = jwt.MapClaims{}
	e, client := newProviderEnv(t, p.config("microsoft", nil))

	tr := e.browser().newTrip(client, "microsoft", promptLogin)
	tr.link = tr.b.signInToken(tr.reqID)
	tr.leave()

	if status, out := tr.back(); status != 200 {
		t.Fatalf("link: %d %v", status, out)
	}

	if status, out := tr.b.finish(tr.reqID, tr.link); status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}
}
