package apis_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/sms"
	"github.com/doodlemania2/claviger/tools/subscriptions"
	"golang.org/x/oauth2"
)

// claviger.signins has to fall when sign-in is broken: faults of the server or
// of a provider count as errors. No t.Parallel() (see signin_measures_test.go).

// hideTable makes every query on a table fail, as an unavailable database does.
func hideTable(t *testing.T, app *tests.TestApp, name string) (restore func()) {
	t.Helper()
	rename := func(from, to string) {
		if _, err := app.NonconcurrentDB().NewQuery("ALTER TABLE {{" + from + "}} RENAME TO {{" + to + "}}").Execute(); err != nil {
			t.Fatal(err)
		}
	}
	rename(name, "hidden_table")
	return func() { rename("hidden_table", name) }
}

func TestSignInMeasuresServerFaultsOnEveryMethod(t *testing.T) {
	m := installMeasures(t, "collection:users=portal,collection:bidders=auction")
	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")
	_, body := env.request("+12125550123")
	_, code := env.waitText(1)
	_, backup := totpEnroll(t, env.ceremonyEnv, "users", totpBearer(t, env.ceremonyEnv, "users", ceremonyIdentity))
	_, first := totpPasswordSignIn(env.ceremonyEnv, "users", ceremonyIdentity)
	m.signIns("setup", "portal/ok:1")

	env.app.OnRecordAuthRequest().BindFunc(func(e *core.RecordAuthRequestEvent) error {
		return e.InternalServerError("", nil)
	})
	if s, _ := env.verify(body["otpId"].(string), code); s != 500 {
		t.Fatalf("text code: %d", s)
	}
	m.signIns("text code", "auction/error:1 portal/ok:1")

	s, _ := env.do(http.MethodPost, totpURL("users", "auth-with-totp"), map[string]any{"mfaId": first["mfaId"], "code": backup[0]}, "")
	if s != 500 {
		t.Fatalf("authenticator: %d", s)
	}
	m.signIns("authenticator", "auction/error:1 portal/error:1 portal/ok:1")

	defer hideTable(t, env.app, "users")()
	if s, _ := totpPasswordSignIn(env.ceremonyEnv, "users", ceremonyIdentity); s != 500 {
		t.Fatalf("password: %d", s)
	}
	m.signIns("password with the database down", "auction/error:1 portal/error:2 portal/ok:1")
}

func TestSignInMeasuresPasskeyFaults(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)
	authn := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, authn, "key")

	fail := true
	env.app.OnRecordAuthWithWebAuthnRequest().BindFunc(func(e *core.RecordAuthWithWebAuthnRequestEvent) error {
		if fail {
			return e.InternalServerError("", nil)
		}
		return e.Next()
	})
	if s, _ := loginWithPasskey(t, env, authn); s != 500 {
		t.Fatalf("finish: %d", s)
	}
	m.signIns("finish", "portal/error:1")

	// the prompt cannot even open: there will be no finish to count
	env.app.Settings().Meta.AppURL = "::not a url"
	begin := func(path string, body map[string]any) int {
		s, _ := env.do(http.MethodPost, totpURL("users", "auth-with-webauthn/"+path), body, "")
		return s
	}
	if s := begin("login-begin", map[string]any{"identity": ceremonyIdentity}); s != 500 {
		t.Fatalf("begin: %d", s)
	}
	m.signIns("begin", "portal/error:2")

	env.app.Settings().Meta.AppURL = ceremonyAppURL
	fail = false
	if s, b := loginWithPasskey(t, env, authn); s != 200 {
		t.Fatalf("passkey: %d %v", s, b)
	}
	m.signIns("one ok for begin and finish", "portal/error:2 portal/ok:1")
}

func TestSignInMeasuresAbandonedRequest(t *testing.T) {
	m := installMeasures(t, "")
	env := newCeremonyEnv(t)
	env.app.OnRecordAuthWithPasswordRequest().BindFunc(func(e *core.RecordAuthWithPasswordRequestEvent) error {
		return e.InternalServerError("", nil)
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, totpURL("users", "auth-with-password"),
		strings.NewReader(`{"identity":"`+ceremonyIdentity+`","password":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	env.mux.ServeHTTP(httptest.NewRecorder(), req)
	m.signIns("the client gave up", "")
}

// the provider of the tests below: it fails the way its variables say
type faultyProvider struct{ auth.BaseProvider }

var faultyTokenErr, faultyUserErr error

func (faultyProvider) FetchToken(string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "abc"}, faultyTokenErr
}

func (faultyProvider) FetchAuthUser(*oauth2.Token) (*auth.AuthUser, error) {
	return &auth.AuthUser{Id: "faulty_1", Email: ceremonyIdentity}, faultyUserErr
}

func init() {
	auth.Providers["test_faulty"] = func() auth.Provider { return &faultyProvider{} }
}

func TestSignInMeasuresOAuth2ProviderFaults(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)
	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.OAuth2.Enabled = true
	users.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_faulty", ClientId: "123", ClientSecret: "456"}}
	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}

	run := func(step, token string, tokenErr, userErr error, want string) {
		t.Helper()
		faultyTokenErr, faultyUserErr = tokenErr, userErr
		env.do(http.MethodPost, totpURL("users", "auth-with-oauth2"),
			map[string]any{"provider": "test_faulty", "code": "123", "redirectURL": "https://example.com"}, token)
		m.signIns(step, want)
	}
	down := &url.Error{Op: "Post", URL: "https://provider.test", Err: errors.New("connection refused")}

	run("a stale or replayed code", "", &oauth2.RetrieveError{ErrorCode: "invalid_grant"}, nil, "")
	run("unreachable", "", down, nil, "portal/error:1")
	run("our client secret expired", "", &oauth2.RetrieveError{ErrorCode: "invalid_client"}, nil, "portal/error:2")
	run("no user info", "", nil, down, "portal/error:3")
	run("connecting a provider while signed in", ceremonyUserToken, down, nil, "portal/error:3")
	run("working again", "", nil, nil, "portal/error:3 portal/ok:1")
}

func TestSignInMeasuresSameWindowAnswers(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newSameWindowEnv(t)

	link := ""
	run := func(step, answer, want string) {
		t.Helper()
		c := newBrowser(t)
		state := env.start(t, c, link)
		q := url.Values{"state": {state}}
		if answer != "" {
			q.Set("error", answer)
		}
		env.answer(t, c, q)
		if s, _ := env.finish(t, c, state); s != 400 {
			t.Fatalf("%s: finish %d", step, s)
		}
		env.finish(t, c, state) // a replay
		m.signIns(step, want)
	}

	run("cancel", "access_denied", "")
	run("cancel at Apple", "user_cancelled_authorize", "")
	run("provider fault", "server_error", "portal/error:1")
	run("provider busy", "temporarily_unavailable", "portal/error:2")
	run("no code and no reason", "", "portal/error:3")
	link = ceremonyUserToken
	run("connecting while signed in", "server_error", "portal/error:3")
}

func TestSignInMeasuresPopUpAnswers(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)

	run := func(step, answer string, signedIn bool, want string) {
		t.Helper()
		client := subscriptions.NewDefaultClient()
		client.Subscribe("@oauth2")
		go func() { // the page that waits on the realtime connection
			for range client.Channel() {
			}
		}()
		if signedIn {
			users, _ := env.app.FindCollectionByNameOrId("users")
			client.Set("auth", core.NewRecord(users))
		}
		env.app.SubscriptionsBroker().Register(client)
		for range 2 { // the second one is a replay
			env.do(http.MethodGet, "/api/oauth2-redirect?state="+client.Id()+"&error="+answer, nil, "")
		}
		client.Discard()
		m.signIns(step, want)
	}

	run("cancel", "access_denied", false, "")
	// the redirect names no collection
	run("provider fault", "server_error", false, "other/error:1")
	run("connecting while signed in", "server_error", true, "other/error:1")
}

func TestSignInMeasuresSSOFaults(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})
	startURL := "/api/sso/start?connection=" + connID + "&returnTo=%2Foidc%2Flogin"

	start := func(b *ssoBrowser) (code, state string) {
		t.Helper()
		res := b.do(http.MethodGet, startURL, "", nil)
		return env.idp.approve(res.Header().Get("Location"), idClaims("sub-a", "a@"+ssoDomain, true, nil), false)
	}

	b := env.browser()
	_, state := start(b)
	b.do(http.MethodGet, "/api/sso/callback?error=server_error&state="+state, "", nil)
	m.signIns("the provider reports a fault", "portal/error:1")
	b.do(http.MethodGet, "/api/sso/callback?error=server_error&state="+state, "", nil)
	m.signIns("a replayed callback", "portal/error:1")

	// the exchange of our own page
	b = env.browser()
	code, state := start(b)
	body := `{"code":"` + env.callback(b, code, state).Query().Get("sso_code") + `"}`
	restore := hideTable(t, env.app, core.CollectionNameSSOFlows)
	env.must(b.do(http.MethodPost, "/api/sso/exchange", body, nil), 500)
	m.signIns("exchange with the database down", "portal/error:2")
	env.browser().do(http.MethodGet, "/api/sso/callback?code=x&state=y", "", nil)
	m.signIns("callback with the database down", "portal/error:3")
	restore()
	env.must(b.do(http.MethodPost, "/api/sso/exchange", body, nil), 200)
	m.signIns("exchange", "portal/error:3 portal/ok:1")
	env.must(b.do(http.MethodPost, "/api/sso/exchange", body, nil), 400)
	m.signIns("a replayed exchange", "portal/error:3 portal/ok:1")

	env.browser().do(http.MethodGet, "/api/sso/start?connection=missing&returnTo=%2Foidc%2Flogin", "", nil)
	m.signIns("a connection that is off", "portal/error:3 portal/ok:1")

	b = env.browser()
	code, state = start(b)
	env.idp.srv.Close()
	env.callback(b, code, state)
	m.signIns("the provider went down", "portal/error:4 portal/ok:1")
}

func TestSignInMeasuresSSOProviderUnreachableAtStart(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})
	env.idp.srv.Close()

	env.must(env.browser().do(http.MethodGet, "/api/sso/start?connection="+connID+"&returnTo=%2Foidc%2Flogin", "", nil), 502)
	m.signIns("start", "portal/error:1")
}

func TestMeasuresCodeFaultsBeforeTheSend(t *testing.T) {
	m := installMeasures(t, "")
	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")
	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.OTP.Enabled = true
	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}
	askEmail := func(email string) int {
		s, _ := env.do(http.MethodPost, totpURL("users", "request-otp"), map[string]any{"email": email}, "")
		return s
	}

	env.request("not a number")
	askEmail("not an address")
	m.codes("malformed", "")

	env.app.Store().Set(core.SMSSenderStoreKey, sms.Sender(nil))
	if s, _ := env.request("+12125550123"); s != 503 {
		t.Fatalf("no sender: %d", s)
	}
	m.codes("text messages are on but no sender is set up", "error:1")

	restore := hideTable(t, env.app, core.CollectionNameOTPs)
	if s := askEmail(ceremonyIdentity); s < 400 {
		t.Fatalf("codes table down: %d", s)
	}
	m.codes("the code cannot be stored", "error:2")
	restore()

	defer hideTable(t, env.app, "users")()
	if s := askEmail(ceremonyIdentity); s != 500 {
		t.Fatalf("accounts down: %d", s)
	}
	m.codes("the account cannot be read", "error:3")
	m.signIns("codes are not sign-ins", "")
}
