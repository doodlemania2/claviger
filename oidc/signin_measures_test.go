package oidc_test

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
	"github.com/doodlemania2/claviger/tools/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The header the hosted sign-in page sends with every sign-in call.
const signInRefHeader = "X-Claviger-Sign-In"

// signInMeasures installs a process-wide telemetry instance (never use it in a
// parallel test) and returns a reader of the claviger.signins points that are not 0.
func signInMeasures(t *testing.T, apps string) func() map[string]int64 {
	t.Helper()
	t.Setenv("CLAVIGER_SIGNIN_APPS", apps)

	reader := sdkmetric.NewManualReader()
	tel, err := telemetry.Setup(context.Background(), telemetry.Options{MetricReaders: []sdkmetric.Reader{reader}})
	if err != nil {
		t.Fatal(err)
	}
	telemetry.SetActive(tel)
	t.Cleanup(func() {
		telemetry.SetActive(nil)
		_ = tel.Shutdown(context.Background())
	})

	return func() map[string]int64 {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		out := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if m.Name != "claviger.signins" || !ok {
					continue
				}
				for _, p := range sum.DataPoints {
					app, _ := p.Attributes.Value("app")
					result, _ := p.Attributes.Value("result")
					if p.Value != 0 {
						out[app.AsString()+"/"+result.AsString()] = p.Value
					}
				}
			}
		}
		return out
	}
}

func wantMeasures(t *testing.T, step string, got, want map[string]int64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %v, want %v", step, got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %v, want %v", step, got, want)
		}
	}
}

// pageSignIn is the password call of the hosted page.
func (b *browser) pageSignIn(ref, password string) (int, string) {
	status, out := b.json("POST", "/api/collections/users/auth-with-password",
		map[string]any{"identity": testEmail, "password": password}, map[string]string{signInRefHeader: ref})
	token, _ := out["token"].(string)
	return status, token
}

func TestHostedSignInIsCountedOnceForItsClient(t *testing.T) {
	// the client ids exist only after the app does, so telemetry starts after them
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	other, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	got := signInMeasures(t, "client:"+web+"=web,collection:users=portal")

	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)

	if status, _ := b.pageSignIn(reqID, "wrong-password"); status != 400 {
		t.Fatalf("wrong password: %d", status)
	}
	wantMeasures(t, "wrong password", got(), nil)

	_, token := b.pageSignIn(reqID, testPass)
	wantMeasures(t, "the page has yet to finish it", got(), nil)
	if status, out := b.finish(reqID, token); status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}
	once := map[string]int64{"web/ok": 1}
	wantMeasures(t, "sign-in and finish", got(), once)

	// the browser is signed in: the next request is carried without a person
	target, _ := b.authorizeURL(web, authOpts{})
	loc := b.do("GET", target, nil, nil).Header().Get("Location")
	if rec := b.do("GET", loc, nil, nil); rec.Code != 302 || !strings.Contains(rec.Header().Get("Location"), "/authorize/callback") {
		t.Fatalf("expected silent single sign-on, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
	wantMeasures(t, "silent single sign-on", got(), once)

	// a client that is not on the list is "other", not its collection's app
	c := e.browser()
	reqID, _ = c.startAuthorize(other, authOpts{})
	c.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	_, token = c.pageSignIn(reqID, testPass)
	c.finish(reqID, token)
	wantMeasures(t, "unlisted client", got(), map[string]int64{"web/ok": 1, "other/ok": 1})

	// no reference, or a made-up one: a direct sign-in of the collection
	c.pageSignIn("", testPass)
	c.pageSignIn("made-up", testPass)
	c.pageSignIn(strings.Repeat("x", 5000), testPass)
	wantMeasures(t, "direct", got(), map[string]int64{"web/ok": 1, "other/ok": 1, "portal/ok": 3})
}

func TestDeviceSignInIsCountedForItsClient(t *testing.T) {
	e := newEnv(t)
	clientID, secret := deviceClient(e, nil)
	got := signInMeasures(t, "client:"+clientID+"=tv")

	d := e.mustDeviceStart(clientID, secret, "openid")
	b := e.browser()
	ref, _ := b.enterCode(d.userCode)
	_, token := b.pageSignIn(ref, testPass)
	finish := func() int {
		status, _ := b.json("POST", "/oidc/device/finish", map[string]any{"ref": ref}, map[string]string{"Authorization": token})
		return status
	}
	allow := refuseUpdates(t, e, core.CollectionNameOAuthDeviceCodes)
	if status := finish(); status != 500 {
		t.Fatalf("finish with the database refusing writes: %d", status)
	}
	wantMeasures(t, "device finish fails", got(), map[string]int64{"tv/error": 1})
	allow()
	if status := finish(); status != 200 {
		t.Fatalf("finish: %d", status)
	}
	wantMeasures(t, "device", got(), map[string]int64{"tv/error": 1, "tv/ok": 1})
}

// refuseUpdates makes every update of a table fail, as a full disk does.
func refuseUpdates(t *testing.T, e *env, table string) (allow func()) {
	t.Helper()
	run := func(q string) {
		if _, err := e.app.NonconcurrentDB().NewQuery(q).Execute(); err != nil {
			t.Fatal(err)
		}
	}
	if core.DialectOf(e.app).Name() == dialect.PostgresName {
		run("CREATE OR REPLACE FUNCTION refuse_updates() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$ LANGUAGE plpgsql")
		run("CREATE TRIGGER refuse_updates BEFORE UPDATE ON {{" + table + "}} FOR EACH ROW EXECUTE FUNCTION refuse_updates()")
		return func() { run("DROP TRIGGER refuse_updates ON {{" + table + "}}") }
	}
	run("CREATE TRIGGER refuse_updates BEFORE UPDATE ON {{" + table + "}} BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	return func() { run("DROP TRIGGER refuse_updates") }
}

func TestHostedFinishFaultIsTheErrorOfItsSignIn(t *testing.T) {
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	got := signInMeasures(t, "client:"+web+"=web")

	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	_, token := b.pageSignIn(reqID, testPass)

	allow := refuseUpdates(t, e, core.CollectionNameOAuthRequests)
	if status, _ := b.finish(reqID, token); status != 500 {
		t.Fatalf("finish: %d", status)
	}
	wantMeasures(t, "our fault at the finish: one error, no ok", got(), map[string]int64{"web/error": 1})
	allow()

	if status, _ := b.finish(reqID, token); status != 200 {
		t.Fatal("finish")
	}
	counted := map[string]int64{"web/error": 1, "web/ok": 1}
	wantMeasures(t, "the second try", got(), counted)

	// stale: the request is done, or never was one
	b.finish(reqID, token)
	b.finish("made-up", token)
	wantMeasures(t, "a replayed or stale page", got(), counted)

	// what follows a counted sign-in is never counted again, faults included
	refuseUpdates(t, e, core.CollectionNameOAuthRequests)
	b.do("GET", "/oidc/authorize/callback?id="+url.QueryEscape(reqID), nil, nil)
	wantMeasures(t, "the client's callback", got(), counted)

	// with the requests unreadable the page's app is unknown, the fault is not
	if _, err := e.app.NonconcurrentDB().NewQuery("ALTER TABLE {{" + core.CollectionNameOAuthRequests + "}} RENAME TO hidden_table").Execute(); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.finish(reqID, token); status != 500 {
		t.Fatalf("finish with the requests unreadable: %d", status)
	}
	wantMeasures(t, "unreadable", got(), map[string]int64{"web/error": 1, "web/ok": 1, "other/error": 1})
}

func TestHostedSignInOfANonMemberIsNotAFault(t *testing.T) {
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	got := signInMeasures(t, "client:"+web+"=web")

	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	_, token := b.pageSignIn(reqID, testPass)
	if _, err := e.app.NonconcurrentDB().NewQuery("UPDATE {{" + core.CollectionNameOAuthClients + "}} SET [[org]] = 'someoneelses000'").Execute(); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.finish(reqID, token); status != 403 {
		t.Fatalf("finish: %d", status)
	}
	wantMeasures(t, "signed in, but not a member", got(), nil)
}

// The credentials were accepted, and then the page lost the person.
func TestHostedFinishThatLosesThePersonIsAnError(t *testing.T) {
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	tv, secret := deviceClient(e, nil)
	got := signInMeasures(t, "client:"+web+"=web,client:"+tv+"=tv")

	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	_, token := b.pageSignIn(reqID, testPass)

	other := e.browser() // without the binding cookie
	for _, garbage := range []string{"", "x", "Bearer x", token + "x"} {
		other.finish(reqID, garbage)
	}
	wantMeasures(t, "no account needed", got(), nil)

	// {"ref"} is not what this route reads: it must not make a new attempt of each post
	for i := range 3 {
		status, _ := other.json("POST", "/oidc/login/finish", map[string]any{"authRequestID": reqID, "ref": strings.Repeat("r", i+1)},
			map[string]string{"Authorization": token})
		if status != 403 {
			t.Fatalf("lost cookie: %d", status)
		}
	}
	wantMeasures(t, "lost cookie, three times", got(), map[string]int64{"web/error": 1})

	next, _ := b.startAuthorize(web, authOpts{})
	other.finish(next, token)
	wantMeasures(t, "another attempt", got(), map[string]int64{"web/error": 2})

	if status, _ := b.finish(reqID, token); status != 200 {
		t.Fatal("the right browser still finishes")
	}
	wantMeasures(t, "finished", got(), map[string]int64{"web/error": 2, "web/ok": 1})

	d := e.mustDeviceStart(tv, secret, "openid")
	ref, _ := b.enterCode(d.userCode)
	for i := range 3 {
		other.json("POST", "/oidc/device/finish", map[string]any{"ref": ref, "authRequestID": strings.Repeat("r", i+1)},
			map[string]string{"Authorization": token})
	}
	wantMeasures(t, "device", got(), map[string]int64{"web/error": 2, "web/ok": 1, "tv/error": 1})
}

func TestRepeatedHostedFinishIsCountedOnce(t *testing.T) {
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true}) // asks for consent
	got := signInMeasures(t, "client:"+web+"=web")

	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	_, token := b.pageSignIn(reqID, testPass)
	for range 2 {
		if status, out := b.finish(reqID, token); status != 200 || !strings.Contains(out["redirect"].(string), "/consent") {
			t.Fatalf("finish: %d %v", status, out)
		}
	}
	wantMeasures(t, "the page was submitted twice", got(), map[string]int64{"web/ok": 1})
}

// The OpenID Connect library prints the errors of the storage into its answers.
func TestStorageFaultsRevealNoDriverText(t *testing.T) {
	e := newEnv(t)
	web, secret := e.createClient(map[string]any{"firstParty": true})
	b := e.browser()
	reqID, _ := b.startAuthorize(web, authOpts{})
	authorize, _ := b.authorizeURL(web, authOpts{})
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	token := func(grant string) string {
		return url.Values{"grant_type": {grant}, "code": {"x"}, "refresh_token": {"x"}, "device_code": {"x"},
			"redirect_uri": {"https://a.test"}, "client_id": {web}, "client_secret": {secret}}.Encode()
	}

	for _, table := range []string{core.CollectionNameOAuthRequests, core.CollectionNameOAuthClients} {
		if _, err := e.app.NonconcurrentDB().NewQuery("ALTER TABLE {{" + table + "}} RENAME TO hidden_table").Execute(); err != nil {
			t.Fatal(err)
		}
		for _, r := range [][3]string{
			{"GET", authorize},
			{"GET", "/oidc/authorize/callback?id=" + url.QueryEscape(reqID)},
			{"GET", "/oidc/login?authRequestID=" + url.QueryEscape(reqID)},
			{"POST", "/oidc/oauth/token", token("authorization_code")},
			{"POST", "/oidc/oauth/token", token("refresh_token")},
			{"POST", "/oidc/oauth/token", token("urn:ietf:params:oauth:grant-type:device_code")},
			{"POST", "/oidc/device_authorization", url.Values{"client_id": {web}, "client_secret": {secret}, "scope": {"openid"}}.Encode()},
		} {
			rec := b.do(r[0], r[1], form, strings.NewReader(r[2]))
			out := rec.Body.String() + rec.Header().Get("Location")
			for _, leak := range []string{"no such table", "SQL", table} {
				if rec.Code < 300 || strings.Contains(out, leak) {
					t.Errorf("%s %s without %s: %d %s", r[0], r[1], table, rec.Code, out)
				}
			}
		}
		if _, err := e.app.NonconcurrentDB().NewQuery("ALTER TABLE hidden_table RENAME TO {{" + table + "}}").Execute(); err != nil {
			t.Fatal(err)
		}
	}
}

// A client may send any header: it can only pick among the configured apps.
func TestSignInHeaderCannotNameAnApp(t *testing.T) {
	e := newEnv(t)
	web, _ := e.createClient(map[string]any{"public": true, "firstParty": true})
	got := signInMeasures(t, "client:"+web+"=web")

	b := e.browser()
	for _, ref := range []string{"web", web, "client:" + web, "evil", "' OR 1=1 --", "\u00e9", strings.Repeat("web,", 40)} {
		if status, token := b.pageSignIn(ref, testPass); status != 200 || token == "" {
			t.Fatalf("the header %q changed the sign-in: %d", ref, status)
		}
	}
	wantMeasures(t, "forged headers", got(), map[string]int64{"other/ok": 7})
}

// Every sign-in call of the page has to carry the reference.
func TestLoginPageSendsTheSignInReference(t *testing.T) {
	e := newEnv(t)
	js := e.browser().do("GET", "/oidc/assets/login.js", nil, nil).Body.String()
	if n := strings.Count(js, `"`+signInRefHeader+`": requestID`); n != 2 { // post() and the SSO exchange
		t.Errorf("login.js sets the header %d times, want 2", n)
	}
	if !strings.Contains(js, "signInRef: requestID") {
		t.Error("the passkey client is not given the reference")
	}
	client := e.browser().do("GET", "/api/passkeys-client.js", nil, nil).Body.String()
	if !strings.Contains(client, signInRefHeader) {
		t.Error("the passkey client does not send the reference")
	}
}
