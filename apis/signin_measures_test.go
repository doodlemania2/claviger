package apis_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/sms"
	"github.com/doodlemania2/claviger/tools/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// These tests install a process-wide telemetry instance: never t.Parallel().

type measures struct {
	t      *testing.T
	reader *sdkmetric.ManualReader
}

func installMeasures(t *testing.T, apps string) *measures {
	t.Helper()
	t.Setenv("CLAVIGER_SIGNIN_APPS", apps)

	m := &measures{t: t, reader: sdkmetric.NewManualReader()}
	installTelemetry(t, telemetry.Options{MetricReaders: []sdkmetric.Reader{m.reader}})
	return m
}

// nonZero prints the points of a counter that are not 0, for example "users/ok:1".
func (m *measures) nonZero(name string) string {
	m.t.Helper()

	var rm metricdata.ResourceMetrics
	if err := m.reader.Collect(context.Background(), &rm); err != nil {
		m.t.Fatal(err)
	}

	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, metric := range sm.Metrics {
			sum, ok := metric.Data.(metricdata.Sum[int64])
			if metric.Name != name || !ok {
				continue
			}
			for _, p := range sum.DataPoints {
				var key []string
				for _, a := range p.Attributes.ToSlice() {
					key = append(key, a.Value.AsString())
				}
				if p.Value != 0 {
					got[strings.Join(key, "/")] = p.Value
				}
			}
		}
	}
	return strings.TrimSuffix(strings.TrimPrefix(fmt.Sprint(got), "map["), "]")
}

func (m *measures) signIns(step, want string) {
	m.t.Helper()
	if got := m.nonZero("claviger.signins"); got != want {
		m.t.Fatalf("%s: claviger.signins = %q, want %q", step, got, want)
	}
}

// codes waits for the counter: codes are sent in the background.
func (m *measures) codes(step, want string) {
	m.t.Helper()
	got := ""
	for range 200 {
		if got = m.nonZero("claviger.codes.sent"); got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.t.Fatalf("%s: claviger.codes.sent = %q, want %q", step, got, want)
}

func TestSignInMeasuresPasswordRefreshAndMalformed(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)

	token := totpBearer(t, env, "users", ceremonyIdentity)
	m.signIns("password", "portal/ok:1")

	if s, b := env.do(http.MethodPost, totpURL("users", "auth-refresh"), nil, token); s != 200 {
		t.Fatalf("refresh: %d %v", s, b)
	}
	m.signIns("a refresh is not a sign-in", "portal/ok:1")

	env.do(http.MethodPost, totpURL("users", "auth-with-password"), map[string]any{}, "")
	env.do(http.MethodPost, totpURL("missing", "auth-with-password"), map[string]any{"identity": "a", "password": "b"}, "")
	m.signIns("a malformed request is not an attempt", "portal/ok:1")

	env.do(http.MethodPost, totpURL("users", "auth-with-password"), map[string]any{"identity": ceremonyIdentity, "password": "wrong-one"}, "")
	m.signIns("a wrong password is a correct refusal", "portal/ok:1")
	if got := m.nonZero("claviger.auth.attempts"); got != "password/failure:1 password/success:1" {
		t.Fatalf("the refusal belongs to claviger.auth.attempts, got %q", got)
	}

	// a collection that is not on the list
	env.do(http.MethodPost, totpURL("_superusers", "auth-with-password"), map[string]any{"identity": totpSuperuserEmail, "password": "wrong-one"}, "")
	m.signIns("wrong password, unlisted collection", "portal/ok:1")
	totpPasswordSignIn(env, "_superusers", totpSuperuserEmail)
	m.signIns("unlisted collection", "other/ok:1 portal/ok:1")
}

func TestSignInMeasuresServerFaultAndLockout(t *testing.T) {
	m := installMeasures(t, "")
	env := newCeremonyEnv(t)

	fail := true
	env.app.OnRecordAuthWithPasswordRequest().BindFunc(func(e *core.RecordAuthWithPasswordRequestEvent) error {
		if fail {
			return e.InternalServerError("", nil)
		}
		return e.Next()
	})
	if s, _ := totpPasswordSignIn(env, "users", ceremonyIdentity); s != 500 {
		t.Fatalf("expected 500, got %d", s)
	}
	m.signIns("a server fault", "other/error:1")

	fail = false
	env.app.Settings().AccountLockout.MaxFailures = 1
	env.app.Settings().AccountLockout.WindowSeconds = 600
	wrong := map[string]any{"identity": ceremonyIdentity, "password": "wrong-one"}
	env.do(http.MethodPost, totpURL("users", "auth-with-password"), wrong, "")
	if s, _ := env.do(http.MethodPost, totpURL("users", "auth-with-password"), wrong, ""); s != 429 {
		t.Fatalf("expected 429, got %d", s)
	}
	m.signIns("a wrong password and a lockout", "other/error:1")
}

func TestSignInMeasuresSecondFactorCountsOnce(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)

	_, backup := totpEnroll(t, env, "users", totpBearer(t, env, "users", ceremonyIdentity))
	m.signIns("before enrolling", "portal/ok:1")

	s, body := totpPasswordSignIn(env, "users", ceremonyIdentity)
	if s != 401 || body["mfaId"] == nil {
		t.Fatalf("first factor: %d %v", s, body)
	}
	m.signIns("the first factor finishes nothing", "portal/ok:1")

	second := func(code string) int {
		s, _ := env.do(http.MethodPost, totpURL("users", "auth-with-totp"), map[string]any{"mfaId": body["mfaId"], "code": code}, "")
		return s
	}
	if s := second("not-a-code"); s != 400 {
		t.Fatalf("wrong code: %d", s)
	}
	m.signIns("wrong second factor", "portal/ok:1")

	if s := second(backup[0]); s != 200 {
		t.Fatalf("second factor: %d", s)
	}
	m.signIns("one sign-in, two factors", "portal/ok:2")
}

func TestSignInMeasuresPasskey(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)
	auth := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, auth, "key")
	before := m.nonZero("claviger.signins")

	if s, b := loginWithPasskey(t, env, auth); s != 200 {
		t.Fatalf("passkey: %d %v", s, b)
	}
	if before != "" {
		t.Fatalf("registering a passkey counted: %q", before)
	}
	m.signIns("passkey", "portal/ok:1")

	env.do(http.MethodPost, totpURL("users", "auth-with-webauthn/login-finish"), map[string]any{
		"sessionToken": "gone", "identity": ceremonyIdentity, "id": "x", "rawId": "x", "type": "public-key", "response": map[string]any{},
	}, "")
	m.signIns("passkey session gone", "portal/ok:1")
}

type brokenSMS struct{}

func (brokenSMS) Send(context.Context, *sms.Message) error { return errors.New("carrier refused") }

func TestMeasuresSMSCodes(t *testing.T) {
	m := installMeasures(t, "collection:bidders=auction")
	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	env.request("+12125550199")
	_, body := env.request("+12125550123")
	_, code := env.waitText(1)
	m.codes("only a code that is really sent counts", "ok:1")
	m.signIns("asking for a code is not a sign-in", "")

	id := body["otpId"].(string)
	env.verify(id, "000000x")
	if s, b := env.verify(id, code); s != 200 {
		t.Fatalf("verify: %d %v", s, b)
	}
	m.signIns("text message sign-in, after a wrong code", "auction/ok:1")

	env.app.Store().Set(core.SMSSenderStoreKey, sms.Sender(brokenSMS{}))
	env.request("+12125550123")
	m.codes("a send that failed", "error:1 ok:1")
}

func TestMeasuresEmailCodes(t *testing.T) {
	m := installMeasures(t, "")
	env := newCeremonyEnv(t)
	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.OTP.Enabled = true
	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}

	ask := func(email string) {
		if s, b := env.do(http.MethodPost, totpURL("users", "request-otp"), map[string]any{"email": email}, ""); s != 200 {
			t.Fatalf("request-otp: %d %v", s, b)
		}
	}
	ask("nobody@example.com")
	ask(ceremonyIdentity)
	m.codes("email code", "ok:1")

	env.app.OnMailerRecordOTPSend().BindFunc(func(*core.MailerRecordEvent) error { return errors.New("smtp down") })
	ask(ceremonyIdentity)
	m.codes("email that failed", "error:1 ok:1")
	m.signIns("codes are not sign-ins", "")
}

func TestSignInMeasuresOAuth2(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newCeremonyEnv(t)
	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.CreateRule = nil
	users.OAuth2.Enabled = true
	users.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_noacct", ClientId: "123", ClientSecret: "456"}}
	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}
	run := func(token string) int {
		s, _ := env.do(http.MethodPost, totpURL("users", "auth-with-oauth2"),
			map[string]any{"provider": "test_noacct", "code": "123", "redirectURL": "https://example.com"}, token)
		return s
	}

	if s := run(""); s != 403 {
		t.Fatalf("no account: %d", s)
	}
	m.signIns("no account uses the identity", "")

	if s := run(ceremonyUserToken); s != 200 {
		t.Fatalf("link: %d", s)
	}
	m.signIns("connecting a provider while signed in is not a sign-in", "")

	if s := run(""); s != 200 {
		t.Fatalf("linked sign-in: %d", s)
	}
	m.signIns("provider sign-in", "portal/ok:1")
}

// An organization's identity provider: a refusal is counted at the callback, a
// success at the exchange, and neither twice.
func TestSignInMeasuresSSO(t *testing.T) {
	m := installMeasures(t, "collection:users=portal")
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})

	b := env.browser()
	back := env.signIn(b, connID, idClaims("sub-new", "new@"+ssoDomain, true, nil))
	m.signIns("the callback alone finishes nothing", "")
	env.must(b.do(http.MethodPost, "/api/sso/exchange", `{"code":"`+back.Query().Get("sso_code")+`"}`, nil), 200)
	m.signIns("exchange", "portal/ok:1")

	env.signIn(env.browser(), connID, idClaims("sub-ceo", "ceo@other.org", true, nil))
	m.signIns("a domain the connection does not hold", "portal/ok:1")

	// the person pressed Cancel at the provider
	b = env.browser()
	start := b.do(http.MethodGet, "/api/sso/start?connection="+connID+"&returnTo=%2Foidc%2Flogin", "", nil)
	_, state := env.idp.approve(start.Header().Get("Location"), nil, false)
	b.do(http.MethodGet, "/api/sso/callback?error=access_denied&state="+state, "", nil)
	b.do(http.MethodGet, "/api/sso/callback?code=x&state=made-up", "", nil)
	m.signIns("a cancelled sign-in and a made-up state", "portal/ok:1")
}
