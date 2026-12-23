package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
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
	pkce    pkce
	tokens  map[string]any
}

func (b *browser) newTrip(client, provider string, extra url.Values) *trip {
	b.env.t.Helper()

	reqID, p := b.startAuthorize(client, authOpts{extra: extra})
	if rec := b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil); rec.Code != 200 {
		b.env.t.Fatalf("login page: %d", rec.Code)
	}

	return &trip{b: b, provider: provider, reqID: reqID, pkce: p}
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

// What the provider says about the sign-in decides, on the server, and the app
// can read in its ID token what is known: amr "fed", and provider_auth_time when
// the provider said when the person signed in.
func TestProviderSignInMustBeFresh(t *testing.T) {
	p := newStubProvider(t)
	strict := map[string]any{"requireAuthTime": true}
	ago := func(d time.Duration) jwt.MapClaims { return jwt.MapClaims{"auth_time": time.Now().Add(-d).Unix()} }

	for name, c := range map[string]struct {
		provider core.OAuth2ProviderConfig
		demand   url.Values
		claims   jwt.MapClaims
		nonce    string // "-": the ID token has none
		ok, said bool
	}{
		"microsoft, signed in again":            {p.config("microsoft", nil), promptLogin, ago(0), "", true, true},
		"microsoft, live session":               {p.config("microsoft", nil), promptLogin, ago(time.Hour), "", false, false},
		"microsoft, a clock four minutes off":   {p.config("microsoft", nil), promptLogin, ago(4*time.Minute + 30*time.Second), "", true, true},
		"microsoft, six minutes ago":            {p.config("microsoft", nil), promptLogin, ago(6 * time.Minute), "", false, false},
		"microsoft, does not say":               {p.config("microsoft", nil), promptLogin, jwt.MapClaims{}, "", true, false},
		"microsoft, does not say but must":      {p.config("microsoft", strict), promptLogin, jwt.MapClaims{}, "", false, false},
		"microsoft, no ID token":                {p.config("microsoft", nil), promptLogin, nil, "", true, false},
		"microsoft, no ID token but must":       {p.config("microsoft", strict), promptLogin, nil, "", false, false},
		"microsoft, the answer to another":      {p.config("microsoft", nil), promptLogin, ago(0), "other", false, false},
		"microsoft, the nonce was edited away":  {p.config("microsoft", nil), promptLogin, ago(time.Hour), "-", true, false},
		"google, live session":                  {p.config("google", nil), promptLogin, ago(time.Hour), "", true, true},
		"google, live session but must be new":  {p.config("google", strict), promptLogin, ago(time.Hour), "", false, false},
		"google, does not say":                  {p.config("google", nil), promptLogin, jwt.MapClaims{}, "", true, false},
		"oidc, signed in again":                 {p.config("oidc", nil), promptLogin, ago(0), "", true, true},
		"oidc, live session":                    {p.config("oidc", nil), promptLogin, ago(time.Hour), "", false, false},
		"oidc, does not say":                    {p.config("oidc", nil), promptLogin, jwt.MapClaims{}, "", true, false},
		"oidc, does not say but must":           {p.config("oidc", strict), promptLogin, jwt.MapClaims{}, "", false, false},
		"oidc, no ID token":                     {p.config("oidc", nil), promptLogin, nil, "", true, false},
		"oidc, within max_age":                  {p.config("oidc", nil), maxAgeHour, ago(30 * time.Minute), "", true, true},
		"oidc, older than max_age":              {p.config("oidc", nil), maxAgeHour, ago(2 * time.Hour), "", false, false},
		"plain OAuth2 cannot say":               {p.config("discord", nil), promptLogin, nil, "", true, false},
		"the demand was edited away, live":      {p.config("microsoft", nil), nil, ago(time.Hour), "", true, true},
		"the demand was edited away, untold":    {p.config("microsoft", nil), nil, jwt.MapClaims{}, "", true, false},
		"the demand was edited away, no ID tok": {p.config("microsoft", nil), nil, nil, "", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, client := newProviderEnv(t, c.provider)
			tr := e.browser().newTrip(client, c.provider.Name, c.demand)
			tr.leave()

			var said any

			p.claims = c.claims
			if c.claims != nil {
				if c.said {
					said = float64(c.claims["auth_time"].(int64))
				}

				if c.nonce != "-" {
					p.claims["nonce"] = firstNonEmpty(c.nonce, tr.sent.Get("nonce"))
				}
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

			claims := tr.idClaims(client, out["token"].(string))
			if amr, _ := claims["amr"].([]any); len(amr) != 1 || amr[0] != "fed" {
				t.Errorf("amr %v", claims["amr"])
			}

			if claims["provider_auth_time"] != said {
				t.Errorf("provider_auth_time %v, want %v", claims["provider_auth_time"], said)
			}

			// what apps check today must keep working
			if at, _ := claims["auth_time"].(float64); time.Since(time.Unix(int64(at), 0)).Abs() > time.Minute {
				t.Errorf("auth_time %v", claims["auth_time"])
			}
		})
	}
}

// idClaims finishes the request with the token and returns the ID token's claims.
func (tr *trip) idClaims(client, token string) map[string]any {
	t := tr.b.env.t
	t.Helper()

	status, out := tr.b.finish(tr.reqID, token)
	if status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}

	code := tr.b.resume(out["redirect"].(string)).Query().Get("code")
	tr.tokens = tr.b.env.mustExchange(client, "", loginResult{code: code, pkce: tr.pkce})
	_, claims := decodeJWT(t, tr.tokens["id_token"].(string))

	return claims
}

// openid is a permission of its own at Microsoft, so an ordinary sign-in must
// not start to ask for it: a tenant that approved only User.Read would get a
// new consent prompt. A demanded one needs the ID token (docs/oidc.md).
func TestMicrosoftOpenIDScope(t *testing.T) {
	const common = "https://login.microsoftonline.com/common/oauth2/v2.0/"

	p := newStubProvider(t)
	multi := p.config("microsoft", nil)
	multi.AuthURL, multi.TokenURL = common+"authorize", common+"token"

	for name, c := range map[string]struct {
		provider core.OAuth2ProviderConfig
		demand   url.Values
		openid   bool
	}{
		"one tenant, ordinary":     {p.config("microsoft", nil), nil, false},
		"one tenant, demanded":     {p.config("microsoft", nil), promptLogin, true},
		"many tenants, ordinary":   {multi, nil, true},
		"many tenants, demanded":   {multi, promptLogin, true},
		"email from the ID token":  {p.config("microsoft", map[string]any{"idTokenEmailClaim": "email"}), nil, true},
		"strict does not widen it": {p.config("microsoft", map[string]any{"requireAuthTime": true}), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, client := newProviderEnv(t, c.provider)
			tr := e.browser().newTrip(client, "microsoft", c.demand)
			tr.leave()

			if got := slices.Contains(strings.Fields(tr.sent.Get("scope")), "openid"); got != c.openid {
				t.Fatalf("scope %q, want openid %v", tr.sent.Get("scope"), c.openid)
			}
		})
	}
}

// A silent sign-in and a refresh repeat what the provider said.
func TestProviderAuthTimeStaysWithTheSession(t *testing.T) {
	p := newStubProvider(t)
	at := time.Now().Add(-3 * time.Hour).Unix()
	p.claims = jwt.MapClaims{"auth_time": at}
	e, client := newProviderEnv(t, p.config("microsoft", nil))

	tr := e.browser().newTrip(client, "microsoft", nil)
	tr.leave()
	_, out := tr.back()
	tr.idClaims(client, out["token"].(string))

	silent := tr.b.authorizeKind(client, authOpts{})
	if silent.kind != "code" {
		t.Fatalf("expected a silent sign-in, got %s", silent.kind)
	}

	for what, tokens := range map[string]map[string]any{
		"refresh": refreshed(e, client, tr.tokens), "silent": e.mustExchange(client, "", silent.login("")),
	} {
		if _, claims := decodeJWT(t, tokens["id_token"].(string)); claims["provider_auth_time"] != float64(at) {
			t.Errorf("%s: provider_auth_time %v, want %d", what, claims["provider_auth_time"], at)
		}
	}
}

// With a second factor the session is not "oauth2" any more, but the provider
// still vouched for the first one.
func TestProviderAsTheFirstOfTwoFactors(t *testing.T) {
	p := newStubProvider(t)
	e, client := newProviderEnv(t, p.config("microsoft", nil))
	enableOTP(t, e)

	users, err := e.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.MFA.Enabled = true

	if err := e.app.Save(users); err != nil {
		t.Fatal(err)
	}

	second := func(tr *trip, status int, out map[string]any) string {
		if status != http.StatusUnauthorized || out["mfaId"] == nil {
			t.Fatalf("expected a request for the second factor: %d %v", status, out)
		}

		return tr.b.mustJSON(usersAPI+"auth-with-otp",
			map[string]any{"otpId": emailCode(t, e).Id, "password": "123456", "mfaId": out["mfaId"]}, "")["token"].(string)
	}

	t.Run("asked", func(t *testing.T) {
		tr := e.browser().newTrip(client, "microsoft", promptLogin)
		tr.leave()

		at := time.Now().Unix()
		p.claims = jwt.MapClaims{"nonce": tr.sent.Get("nonce"), "auth_time": at}

		status, out := tr.back()
		claims := tr.idClaims(client, second(tr, status, out))

		if raw, _ := json.Marshal(claims["amr"]); string(raw) != `["fed","otp","mfa"]` || claims["provider_auth_time"] != float64(at) {
			t.Fatalf("amr %s, provider_auth_time %v", raw, claims["provider_auth_time"])
		}
	})

	t.Run("not asked", func(t *testing.T) {
		tr := e.browser().newTrip(client, "microsoft", promptLogin)
		tr.code, tr.verify = "code-direct", "verifier"
		p.claims = jwt.MapClaims{}

		status, out := tr.redeem()
		if status, out := tr.b.finish(tr.reqID, second(tr, status, out)); status != http.StatusUnauthorized {
			t.Fatalf("the second factor hid that the provider was not asked: %d %v", status, out)
		}
	})
}

// A client with requireFreshSignIn does not depend on what the address says.
func TestClientThatAlwaysRequiresANewSignIn(t *testing.T) {
	p := newStubProvider(t)
	e, plain := newProviderEnv(t, p.config("microsoft", nil))
	always, _ := e.createClient(map[string]any{
		"public": true, "firstParty": true, "requireFreshSignIn": true, "allowDeviceFlow": true, "name": "Shared tablet",
	})

	b := e.browser()
	b.login(plain, authOpts{}) // the account is signed in here
	account := ssoIDOf(t, e, e.user().Id)

	if got := b.authorizeKind(plain, authOpts{}); got.kind != "code" {
		t.Fatalf("another client changed: %s", got.kind)
	}

	for name, extra := range map[string]url.Values{
		"nothing asked": nil, "max_age": maxAgeHour, "select_account": {"prompt": {"select_account"}}, "login_hint": {"login_hint": {testEmail}},
	} {
		got := b.authorizeKind(always, authOpts{extra: extra})
		if got.kind != "login" {
			t.Fatalf("%s: expected the sign-in page, got %s", name, got.kind)
		}

		if status, out := b.selectAccount(got.req, account); status != http.StatusBadRequest {
			t.Fatalf("%s: the chooser went around it: %d %v", name, status, out)
		}
	}

	if got := b.authorizeKind(always, authOpts{extra: url.Values{"prompt": {"none"}}}); got.kind != "error" || got.errCode() != "login_required" {
		t.Fatalf("prompt=none: %s %v", got.kind, got.to)
	}

	t.Run("a provider is asked", func(t *testing.T) {
		tr := b.newTrip(always, "microsoft", nil)
		tr.leave()

		if tr.sent.Get("prompt") != "login" {
			t.Fatalf("the provider was asked with %v", tr.sent)
		}

		p.claims = jwt.MapClaims{"nonce": tr.sent.Get("nonce"), "auth_time": time.Now().Add(-time.Hour).Unix()}
		if status, out := tr.back(); oauth2Code(out) != "oauth2_not_fresh" {
			t.Fatalf("a live session was accepted: %d %v", status, out)
		}
	})

	t.Run("on a device", func(t *testing.T) {
		ref, _ := b.enterCode(e.mustDeviceStart(always, "", "openid").userCode)
		b.deviceSignIn(ref, testEmail, testPass) // shows the sign-in page, not the chooser

		ref, _ = b.enterCode(e.mustDeviceStart(always, "", "openid").userCode)
		page := "/oidc/device/verify?ref=" + url.QueryEscape(ref)

		if status, out := b.json("POST", "/oidc/account/select", map[string]any{"flow": "device", "ref": ref, "account": account}, nil); status != http.StatusBadRequest {
			t.Fatalf("the chooser went around it: %d %v", status, out)
		}

		tr := &trip{b: b, provider: "microsoft", returnTo: page}
		if tr.leave(); tr.sent.Get("prompt") != "login" {
			t.Fatalf("the provider was asked with %v", tr.sent)
		}

		tr.code, tr.verify = "code-direct", "verifier"
		p.claims = jwt.MapClaims{}
		_, out := tr.redeem()

		if status, out := b.json("POST", "/oidc/device/finish", map[string]any{"ref": ref}, map[string]string{"Authorization": out["token"].(string)}); status != http.StatusUnauthorized {
			t.Fatalf("a provider that was not asked was accepted: %d %v", status, out)
		}
	})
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
