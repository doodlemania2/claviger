package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/golang-jwt/jwt/v5"
)

// auth_time: an app may refuse a sign-in whose auth_time is before the moment
// the person pressed "Sign in", so every way to sign in must set it, prompt=login
// must renew it, and nothing else may.

// signInSteps signs in on the hosted page of a request. Each step is one thing
// the person does; the last one completes the sign-in and returns the token.
type signInSteps []func(reqID string) string

type authTimeCase struct {
	e     *env
	b     *browser
	steps signInSteps
	// what the client is created with, besides public
	client map[string]any
}

const authTimePause = 1100 * time.Millisecond // so that every step has its own second

// authorized is a finished authorize request.
type authorized struct {
	result loginResult
	after  time.Time // just before the step that completed the sign-in
	before time.Time // just after it
}

// run presses "Sign in" and does the steps.
func (c *authTimeCase) run(clientID string, extra url.Values) authorized {
	t := c.e.t
	t.Helper()

	reqID, p := c.b.startAuthorize(clientID, authOpts{extra: extra})
	if rec := c.b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil); rec.Code != 200 {
		t.Fatalf("the sign-in page was not shown: %d %s", rec.Code, rec.Header().Get("Location"))
	}

	var out authorized

	for _, step := range c.steps {
		time.Sleep(authTimePause)

		out.after = time.Now()
		out.result.token = step(reqID)
		out.before = time.Now()
	}

	time.Sleep(authTimePause)

	status, fin := c.b.finish(reqID, out.result.token)
	if status != 200 {
		t.Fatalf("finish: %d %v", status, fin)
	}

	out.result.code = c.b.resume(fin["redirect"].(string)).Query().Get("code")
	out.result.pkce = p

	return out
}

func authTimeOf(t testing.TB, tokens map[string]any) time.Time {
	t.Helper()

	raw, _ := tokens["id_token"].(string)
	_, claims := decodeJWT(t, raw)

	at, ok := claims["auth_time"].(float64)
	if !ok || at <= 0 {
		t.Fatalf("no auth_time in the ID token: %v", claims)
	}

	return time.Unix(int64(at), 0)
}

// mustBeOf fails unless auth_time is the second in which the last step ran.
func (a authorized) mustBeOf(t testing.TB, what string, at time.Time) {
	t.Helper()

	if at.Before(a.after.Truncate(time.Second)) || at.After(a.before) {
		t.Fatalf("%s: auth_time %s, but the sign-in was completed between %s and %s", what, at, a.after, a.before)
	}
}

// age makes every session and sign-in of the test look d older.
func (e *env) age(d time.Duration) {
	e.t.Helper()

	for table, field := range map[string]string{core.CollectionNameSessions: "created", core.CollectionNameOAuthSso: "authTime"} {
		var rows []struct {
			Id string `db:"id"`
			At string `db:"at"`
		}
		if err := e.app.ConcurrentDB().NewQuery("SELECT [[id]], [[" + field + "]] AS [[at]] FROM {{" + table + "}}").All(&rows); err != nil {
			e.t.Fatal(err)
		}

		const layout = "2006-01-02 15:04:05.000Z"

		for _, r := range rows {
			at, err := time.Parse(layout, r.At)
			if err != nil {
				e.t.Fatal(err)
			}

			if _, err := e.app.NonconcurrentDB().Update(table, dbx.Params{field: at.Add(-d).Format(layout)}, dbx.HashExp{"id": r.Id}).Execute(); err != nil {
				e.t.Fatal(err)
			}
		}
	}
}

func refreshed(e *env, clientID string, tokens map[string]any) map[string]any {
	e.t.Helper()

	status, out := e.refresh(clientID, "", tokens["refresh_token"].(string))
	if status != 200 {
		e.t.Fatalf("refresh: %d %v", status, out)
	}

	return out
}

func TestAuthTimeOfEverySignIn(t *testing.T) {
	for name, build := range map[string]func(*testing.T) *authTimeCase{
		"password":                    passwordCase,
		"passkey":                     passkeyCase,
		"email code":                  emailCodeCase,
		"text message code":           smsCodeCase,
		"password, then TOTP":         totpCase,
		"password, then email code":   mfaCase,
		"Microsoft":                   func(t *testing.T) *authTimeCase { return providerCase(t, "microsoft") },
		"Apple":                       func(t *testing.T) *authTimeCase { return providerCase(t, "apple") },
		"organization single sign-on": orgSSOCase,
	} {
		t.Run(name, func(t *testing.T) {
			c := build(t)

			client := map[string]any{"public": true, "firstParty": true}
			for k, v := range c.client {
				client[k] = v
			}

			id, _ := c.e.createClient(client)

			// an ordinary sign-in, and its refresh
			first := c.run(id, nil)
			tokens := c.e.mustExchange(id, "", first.result)
			original := authTimeOf(t, tokens)
			first.mustBeOf(t, "ordinary sign-in", original)

			time.Sleep(authTimePause)

			tokens = refreshed(c.e, id, tokens)
			if at := authTimeOf(t, tokens); !at.Equal(original) {
				t.Fatalf("a refresh changed auth_time from %s to %s", original, at)
			}

			// two hours later: silent sign-in repeats the old time
			c.e.age(2 * time.Hour)

			silent := c.b.authorizeKind(id, authOpts{})
			if silent.kind != "code" {
				t.Fatalf("expected a silent sign-in, got %s", silent.kind)
			}

			old := authTimeOf(t, c.e.mustExchange(id, "", silent.login("")))
			if want := original.Add(-2 * time.Hour); old.Sub(want).Abs() > time.Second {
				t.Fatalf("silent sign-in: auth_time %s, want the old %s", old, want)
			}

			// prompt=login: a new sign-in, a new time, which a refresh keeps
			again := c.run(id, url.Values{"prompt": {"login"}})
			tokens = c.e.mustExchange(id, "", again.result)
			renewed := authTimeOf(t, tokens)
			again.mustBeOf(t, "prompt=login", renewed)

			time.Sleep(authTimePause)

			if at := authTimeOf(t, refreshed(c.e, id, tokens)); !at.Equal(renewed) {
				t.Fatalf("a refresh changed auth_time from %s to %s", renewed, at)
			}
		})
	}
}

// ---- the ways to sign in

func (b *browser) mustJSON(target string, body map[string]any, bearer string) map[string]any {
	b.env.t.Helper()

	status, out := b.json("POST", target, body, map[string]string{"Authorization": bearer})
	if status < 200 || status > 299 {
		b.env.t.Fatalf("%s: %d %v", target, status, out)
	}

	return out
}

const usersAPI = "/api/collections/users/"

func passwordStep(b *browser) func(string) string {
	return func(string) string {
		return b.mustJSON(usersAPI+"auth-with-password", map[string]any{"identity": testEmail, "password": testPass}, "")["token"].(string)
	}
}

func passwordCase(t *testing.T) *authTimeCase {
	e := newEnv(t)
	b := e.browser()

	return &authTimeCase{e: e, b: b, steps: signInSteps{passwordStep(b)}}
}

func passkeyCase(t *testing.T) *authTimeCase {
	e := newEnv(t, envOpts{webauthn: true})
	b := e.browser()
	user := e.user()

	bearer, err := user.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	key := newSoftAuthenticator(t, "example.com")

	begin := b.mustJSON(usersAPI+"auth-with-webauthn/register-begin", map[string]any{"password": testPass}, bearer)
	payload := key.attestation(t, challengeOf(t, begin), appURL)
	payload["sessionToken"], payload["name"] = begin["sessionToken"], "laptop"
	b.mustJSON(usersAPI+"auth-with-webauthn/register-finish", payload, bearer)

	return &authTimeCase{e: e, b: b, steps: signInSteps{func(string) string {
		begin := b.mustJSON(usersAPI+"auth-with-webauthn/login-begin", map[string]any{"identity": testEmail}, "")
		payload := key.assertion(t, challengeOf(t, begin), appURL, user.Id)
		payload["sessionToken"], payload["identity"] = begin["sessionToken"], testEmail

		return b.mustJSON(usersAPI+"auth-with-webauthn/login-finish", payload, "")["token"].(string)
	}}}
}

// emailCode stands in for a code that was sent by email.
func emailCode(t *testing.T, e *env) *core.OTP {
	t.Helper()

	otp := core.NewOTP(e.app)
	otp.SetCollectionRef(e.user().Collection().Id)
	otp.SetRecordRef(e.user().Id)
	otp.SetPassword("123456")

	if err := e.app.Save(otp); err != nil {
		t.Fatal(err)
	}

	return otp
}

func enableOTP(t *testing.T, e *env) {
	t.Helper()

	users, err := e.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.OTP.Enabled = true

	if err := e.app.Save(users); err != nil {
		t.Fatal(err)
	}
}

func emailCodeCase(t *testing.T) *authTimeCase {
	e := newEnv(t)
	enableOTP(t, e)

	b := e.browser()

	var otp *core.OTP

	return &authTimeCase{e: e, b: b, steps: signInSteps{
		func(string) string { otp = emailCode(t, e); return "" },
		func(string) string {
			return b.mustJSON(usersAPI+"auth-with-otp", map[string]any{"otpId": otp.Id, "password": "123456"}, "")["token"].(string)
		},
	}}
}

func smsCodeCase(t *testing.T) *authTimeCase {
	e, out := newSMSEnv(t)
	b := e.browser()
	sent, otpID := 0, any(nil)

	return &authTimeCase{e: e, b: b, client: map[string]any{"authCollection": "bidders"}, steps: signInSteps{
		func(string) string {
			sent++
			otpID = b.mustJSON("/api/collections/bidders/request-sms-otp", map[string]any{"phone": bidderPhone}, "")["otpId"]

			return ""
		},
		func(string) string {
			return b.mustJSON("/api/collections/bidders/auth-with-sms-otp",
				map[string]any{"otpId": otpID, "code": out.code(t, sent)}, "")["token"].(string)
		},
	}}
}

// firstFactor signs in with the password and returns what the second factor needs.
func firstFactor(b *browser) string {
	b.env.t.Helper()

	status, out := b.json("POST", usersAPI+"auth-with-password", map[string]any{"identity": testEmail, "password": testPass}, nil)
	if status != http.StatusUnauthorized || out["mfaId"] == nil {
		b.env.t.Fatalf("expected a request for the second factor: %d %v", status, out)
	}

	return out["mfaId"].(string)
}

func totpCase(t *testing.T) *authTimeCase {
	e := newEnv(t)
	b := e.browser()
	bearer := passwordStep(b)("")

	secret := b.mustJSON(usersAPI+"totp/begin", map[string]any{"password": testPass}, bearer)["secret"].(string)

	code, err := security.TOTPCodeAtStep(secret, security.TOTPStep(time.Now()))
	if err != nil {
		t.Fatal(err)
	}

	// each backup code is good for one second factor
	backup := b.mustJSON(usersAPI+"totp/confirm", map[string]any{"code": code}, bearer)["backupCodes"].([]any)
	mfaID := ""

	return &authTimeCase{e: e, b: b, steps: signInSteps{
		func(string) string { mfaID = firstFactor(b); return "" },
		func(string) string {
			code := backup[0]
			backup = backup[1:]

			return b.mustJSON(usersAPI+"auth-with-totp", map[string]any{"mfaId": mfaID, "code": code}, "")["token"].(string)
		},
	}}
}

func mfaCase(t *testing.T) *authTimeCase {
	e := newEnv(t, envOpts{mfa: true})
	enableOTP(t, e)

	b := e.browser()
	mfaID := ""

	return &authTimeCase{e: e, b: b, steps: signInSteps{
		func(string) string { mfaID = firstFactor(b); return "" },
		func(string) string {
			return b.mustJSON(usersAPI+"auth-with-otp",
				map[string]any{"otpId": emailCode(t, e).Id, "password": "123456", "mfaId": mfaID}, "")["token"].(string)
		},
	}}
}

// providerCase is "Continue with Apple / Microsoft". The provider does not say
// when the person signed in there.
func providerCase(t *testing.T, name string) *authTimeCase {
	p := newStubProvider(t)
	p.claims = jwt.MapClaims{"sub": "stub-1"}
	cfg := p.config(name, nil)

	nonce := "" // the provider repeats it

	if name == "apple" {
		cfg.TokenURL = newAppleStub(t, &nonce).URL
	}

	e, _ := newProviderEnv(t, cfg)
	b := e.browser()

	var tr *trip

	return &authTimeCase{e: e, b: b, steps: signInSteps{
		func(reqID string) string {
			tr = &trip{b: b, provider: name, reqID: reqID}
			tr.leave()
			nonce = tr.sent.Get("nonce")
			p.claims["nonce"] = nonce

			return ""
		},
		func(string) string {
			status, out := tr.back()
			if status != 200 {
				t.Fatalf("sign-in with %s: %d %v", name, status, out)
			}

			return out["token"].(string)
		},
	}}
}

// newAppleStub is Apple's token endpoint. The key set has a fixed address, so
// the default HTTP client is sent to a local one for the test.
func newAppleStub(t *testing.T, nonce *string) *httptest.Server {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "apple", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(keys.Close)

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialTLSContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, network, keys.Listener.Addr().String())
	}

	prev := http.DefaultClient.Transport
	http.DefaultClient.Transport = tr

	t.Cleanup(func() { http.DefaultClient.Transport = prev })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://appleid.apple.com", "aud": "123", "sub": "apple-1", "email": testEmail, "email_verified": true,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": *nonce,
		})
		tok.Header["kid"] = "apple"
		signed, _ := tok.SignedString(key)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "token_type": "Bearer", "expires_in": 3600, "id_token": signed})
	}))
	t.Cleanup(srv.Close)

	return srv
}

type orgIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	nonce string
	txt   []string
}

func (p *orgIdP) LookupTXT(context.Context, string) ([]string, error) { return p.txt, nil }

func (p *orgIdP) serve(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token",
		"jwks_uri": p.srv.URL + "/jwks", "token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
	}

	switch r.URL.Path {
	case "/jwks":
		out = map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
		}}}
	case "/token":
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": p.srv.URL, "aud": "org-client", "sub": "org-1", "email": testEmail, "email_verified": true, "nonce": p.nonce,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "auth_time": now.Unix(),
		})
		tok.Header["kid"] = "k1"
		signed, _ := tok.SignedString(p.key)
		out = map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": signed}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func orgSSOCase(t *testing.T) *authTimeCase {
	e := newEnv(t)
	org := seedOIDCOrgs(t, e).org
	b := e.browser()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	p := &orgIdP{key: key}
	p.srv = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	t.Cleanup(sso.SetHTTPClient(p.srv.Client()))
	t.Cleanup(sso.SetResolver(p))

	api := "/api/orgs/" + org.Id + "/sso/"
	conn := b.mustJSON(api+"connections", map[string]any{
		"name": "Org", "issuer": p.srv.URL, "clientId": "org-client", "clientSecret": "org-secret", "enabled": true, "jit": true,
	}, e.super)["id"].(string)
	domain := b.mustJSON(api+"domains", map[string]any{"domain": "example.com", "connection": conn}, e.super)["id"].(string)

	rec, err := e.app.FindRecordById(core.CollectionNameSSODomains, domain)
	if err != nil {
		t.Fatal(err)
	}

	p.txt = []string{core.SSOVerificationPrefix + rec.GetString("token")}

	if out := b.mustJSON(api+"domains/"+domain+"/verify", nil, e.super); out["verified"] != true {
		t.Fatalf("verify: %v", out)
	}

	state := ""

	return &authTimeCase{e: e, b: b, steps: signInSteps{
		func(reqID string) string {
			page := url.QueryEscape("/oidc/login?authRequestID=" + reqID)

			to, err := url.Parse(b.do("GET", "/api/sso/start?connection="+conn+"&returnTo="+page, nil, nil).Header().Get("Location"))
			if err != nil || to.Query().Get("state") == "" {
				t.Fatalf("start: %v %v", to, err)
			}

			state, p.nonce = to.Query().Get("state"), to.Query().Get("nonce")

			return ""
		},
		func(string) string {
			back, err := url.Parse(b.do("GET", "/api/sso/callback?code=abc&state="+url.QueryEscape(state), nil, nil).Header().Get("Location"))
			if err != nil || back.Query().Get("sso_code") == "" {
				t.Fatalf("callback: %v %v", back, err)
			}

			return b.mustJSON("/api/sso/exchange", map[string]any{"code": back.Query().Get("sso_code")}, "")["token"].(string)
		},
	}}
}

// ---- what else could give an app an old time

// The provider's own auth_time never becomes ours: ours is when the person came
// back, even if they signed in at the provider long ago (provider_auth_time).
func TestAuthTimeIsNotTheProvidersOwn(t *testing.T) {
	p := newStubProvider(t)
	p.claims = jwt.MapClaims{"sub": "stub-1", "auth_time": time.Now().Add(-3 * time.Hour).Unix()}

	e, client := newProviderEnv(t, p.config("microsoft", nil))
	c := &authTimeCase{e: e, b: e.browser()}
	c.steps = signInSteps{func(reqID string) string {
		tr := &trip{b: c.b, provider: "microsoft", reqID: reqID}
		tr.leave()

		_, out := tr.back()

		return out["token"].(string)
	}}

	got := c.run(client, nil)
	tokens := e.mustExchange(client, "", got.result)
	got.mustBeOf(t, "Microsoft with a live session", authTimeOf(t, tokens))

	// the app can tell all the same
	if _, claims := decodeJWT(t, tokens["id_token"].(string)); claims["provider_auth_time"] != float64(p.claims["auth_time"].(int64)) {
		t.Fatalf("provider_auth_time %v", claims["provider_auth_time"])
	}
}

// prompt=login leaves no way to go on with an account the browser already has.
func TestAuthTimeAndTheChooser(t *testing.T) {
	e := newEnv(t)
	client, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	b, first, _ := twoAccounts(t, e, client)
	e.age(2 * time.Hour)

	account := ssoIDOf(t, e, first.Id)
	old := time.Now().Add(-2 * time.Hour)

	// without it, the chosen account keeps its old time
	for _, prompt := range []url.Values{nil, {"prompt": {"select_account"}}} {
		r := b.authorizeKind(client, authOpts{extra: prompt})
		if r.kind != "chooser" {
			t.Fatalf("%v: expected the chooser, got %s", prompt, r.kind)
		}

		status, out := b.selectAccount(r.req, account)
		if status != 200 {
			t.Fatalf("select: %d %v", status, out)
		}

		u := b.resume(out["redirect"].(string))

		at := authTimeOf(t, e.mustExchange(client, "", loginResult{code: u.Query().Get("code"), pkce: r.pkce}))
		if at.Sub(old).Abs() > time.Minute {
			t.Fatalf("%v: auth_time %s, want about %s", prompt, at, old)
		}
	}

	for _, extra := range []url.Values{
		{"prompt": {"login"}}, {"prompt": {"login select_account"}}, {"prompt": {"select_account login"}},
		{"prompt": {"login"}, "login_hint": {testEmail}},
	} {
		r := b.authorizeKind(client, authOpts{extra: extra})
		if r.kind != "login" {
			t.Fatalf("%v: expected the sign-in page, got %s", extra, r.kind)
		}

		if status, out := b.selectAccount(r.req, account); status != http.StatusBadRequest {
			t.Fatalf("%v: an old session was accepted: %d %v", extra, status, out)
		}
	}

	// max_age=0 with select_account shows the accounts, but none can go on
	r := b.authorizeKind(client, authOpts{extra: url.Values{"max_age": {"0"}, "prompt": {"select_account"}}})
	if status, out := b.selectAccount(r.req, account); status != http.StatusBadRequest {
		t.Fatalf("max_age=0: an old session was accepted: %d %v", status, out)
	}
}

// Under prompt=login, a Claviger token from before the request is refused, so
// auth_time cannot be more than a second older than the request.
func TestAuthTimeOlderThanTheRequestIsRefused(t *testing.T) {
	e := newEnv(t)
	client, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	b := e.browser()
	token := passwordStep(b)("")
	e.age(5 * time.Minute) // still young enough for an ordinary request

	reqID, _ := b.startAuthorize(client, authOpts{extra: url.Values{"prompt": {"login"}}})
	b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil)

	if status, out := b.finish(reqID, token); status != http.StatusUnauthorized {
		t.Fatalf("a five minute old sign-in met prompt=login: %d %v", status, out)
	}

	// without prompt=login it counts, with its own time
	reqID, p := b.startAuthorize(client, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+reqID, nil, nil)

	status, out := b.finish(reqID, token)
	if status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}

	u := b.resume(out["redirect"].(string))

	at := authTimeOf(t, e.mustExchange(client, "", loginResult{code: u.Query().Get("code"), pkce: p}))
	if ago := time.Since(at); ago < 5*time.Minute || ago > 6*time.Minute {
		t.Fatalf("auth_time is %s ago, want five minutes", ago)
	}
}

// The device flow has no prompt: with an account the browser already has,
// auth_time is old.
func TestAuthTimeInTheDeviceFlow(t *testing.T) {
	e := newEnv(t)
	client, _ := deviceClient(e, map[string]any{"public": true})
	b := e.browser()

	get := func(pick func(ref string)) time.Time {
		d := e.mustDeviceStart(client, "", "openid offline_access")
		ref, _ := b.enterCode(d.userCode)
		pick(ref)

		if status, out := b.decide(ref, true); status != 200 {
			t.Fatalf("approve: %d %v", status, out)
		}

		e.rewindPolls()

		status, tok := e.devicePoll(client, "", d)
		if status != 200 {
			t.Fatalf("poll: %d %v", status, tok)
		}

		at := authTimeOf(t, tok)
		if r := authTimeOf(t, refreshed(e, client, tok)); !r.Equal(at) {
			t.Fatalf("a refresh changed auth_time from %s to %s", at, r)
		}

		return at
	}

	if ago := time.Since(get(func(ref string) { b.deviceSignIn(ref, testEmail, testPass) })); ago > 10*time.Second {
		t.Fatalf("a new sign-in is %s old", ago)
	}

	e.age(2 * time.Hour)

	ago := time.Since(get(func(ref string) {
		out := b.mustJSON("/oidc/account/select", map[string]any{"flow": "device", "ref": ref, "account": ssoIDOf(t, e, e.user().Id)}, "")
		if out["redirect"] != "/oidc/device/verify?ref="+url.QueryEscape(ref) {
			t.Fatalf("select: %v", out)
		}
	}))
	if ago < 2*time.Hour || ago > 2*time.Hour+time.Minute {
		t.Fatalf("the chosen account's auth_time is %s ago, want two hours", ago)
	}
}
