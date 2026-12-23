package oidc_test

import (
	"context"
	"net/url"
	"strings"
	"testing"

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
	wantMeasures(t, "wrong password", got(), map[string]int64{"web/error": 1})

	_, token := b.pageSignIn(reqID, testPass)
	if status, out := b.finish(reqID, token); status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}
	once := map[string]int64{"web/error": 1, "web/ok": 1}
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
	c.pageSignIn(reqID, testPass)
	wantMeasures(t, "unlisted client", got(), map[string]int64{"web/error": 1, "web/ok": 1, "other/ok": 1})

	// no reference, or a made-up one: a direct sign-in of the collection
	c.pageSignIn("", testPass)
	c.pageSignIn("made-up", testPass)
	c.pageSignIn(strings.Repeat("x", 5000), testPass)
	wantMeasures(t, "direct", got(), map[string]int64{"web/error": 1, "web/ok": 1, "other/ok": 1, "portal/ok": 3})
}

func TestDeviceSignInIsCountedForItsClient(t *testing.T) {
	e := newEnv(t)
	clientID, secret := deviceClient(e, nil)
	got := signInMeasures(t, "client:"+clientID+"=tv")

	d := e.mustDeviceStart(clientID, secret, "openid")
	b := e.browser()
	ref, _ := b.enterCode(d.userCode)
	b.pageSignIn(ref, testPass)
	wantMeasures(t, "device", got(), map[string]int64{"tv/ok": 1})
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
