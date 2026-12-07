package oidc_test

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/oidc"
	"github.com/doodlemania2/claviger/tools/sms"
)

// Claviger #178: a client of a collection that signs in by text message.

const bidderPhone = "+12125550123"

type smsOutbox struct {
	mu   sync.Mutex
	sent []sms.Message
}

func (o *smsOutbox) Send(_ context.Context, m *sms.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, *m)
	return nil
}

func (o *smsOutbox) code(t *testing.T, n int) string {
	t.Helper()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		o.mu.Lock()
		if len(o.sent) >= n {
			body := o.sent[n-1].Body
			o.mu.Unlock()
			return strings.Fields(body)[0]
		}
		o.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("expected %d text message(s)", n)
	return ""
}

func newSMSEnv(t *testing.T) (*env, *smsOutbox) {
	t.Helper()

	e := newEnv(t)

	col := core.NewAuthCollection("bidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
	col.AddIndex("idx_bidders_phone", true, "phone", "phone != ''")
	col.PasswordAuth.Enabled = false
	col.SMSOTP = core.SMSOTPConfig{
		Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified",
		AllowedRegions: []string{"US"}, SignUp: true,
	}
	if err := e.app.Save(col); err != nil {
		t.Fatal(err)
	}

	out := &smsOutbox{}
	e.app.Store().Set(core.SMSSenderStoreKey, sms.Sender(out))

	return e, out
}

// smsLogin runs authorize and a text-message sign-in on the hosted page's
// endpoints, and returns the code for the client.
func (b *browser) smsLogin(t *testing.T, out *smsOutbox, n int, clientID string, o authOpts) loginResult {
	t.Helper()

	delete(b.cookies, "claviger_oidc_sso")

	reqID, p := b.startAuthorize(clientID, o)
	if rec := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil); rec.Code != 200 {
		t.Fatalf("login page: %d", rec.Code)
	}

	status, body := b.json("POST", "/api/collections/bidders/request-sms-otp", map[string]any{"phone": bidderPhone}, nil)
	if status != 200 {
		t.Fatalf("request-sms-otp: %d %v", status, body)
	}

	status, body = b.json("POST", "/api/collections/bidders/auth-with-sms-otp",
		map[string]any{"otpId": body["otpId"], "code": out.code(t, n)}, nil)
	if status != 200 {
		t.Fatalf("auth-with-sms-otp: %d %v", status, body)
	}
	token := body["token"].(string)

	status, body = b.finish(reqID, token)
	if status != 200 {
		t.Fatalf("finish: %d %v", status, body)
	}

	u := b.resume(body["redirect"].(string))

	return loginResult{code: u.Query().Get("code"), state: u.Query().Get("state"), pkce: p, token: token}
}

func TestSMSSignInCarriesThePhoneClaims(t *testing.T) {
	e, out := newSMSEnv(t)
	client, secret := e.createClient(map[string]any{
		"authCollection": "bidders", "firstParty": true,
		"scopes": []string{"openid", "profile", "email", "offline_access", "phone"},
	})

	b := e.browser()
	r := b.smsLogin(t, out, 1, client, authOpts{scope: "openid offline_access phone"})
	tokens := e.mustExchange(client, secret, r)

	_, claims := decodeJWT(t, tokens["id_token"].(string))
	if claims["phone_number"] != bidderPhone || claims["phone_number_verified"] != true {
		t.Fatalf("phone claims: %v", claims)
	}
	if claims["collection"] != "bidders" || claims["sub"] == "" {
		t.Fatalf("identity claims: %v", claims)
	}
	if amr, _ := claims["amr"].([]any); !slices.Contains(amr, any("sms")) {
		t.Fatalf("amr: %v", claims["amr"])
	}
	if claims["acr"] != oidc.ACRSMS {
		t.Fatalf("acr: %v", claims["acr"])
	}

	status, info := e.userinfo(tokens["access_token"].(string))
	if status != 200 || info["phone_number"] != bidderPhone {
		t.Fatalf("userinfo: %d %v", status, info)
	}

	// without the phone scope there is no number
	r = b.smsLogin(t, out, 2, client, authOpts{scope: "openid"})
	tokens = e.mustExchange(client, secret, r)
	if _, claims := decodeJWT(t, tokens["id_token"].(string)); claims["phone_number"] != nil {
		t.Fatalf("phone_number without the phone scope: %v", claims)
	}
}

func TestSMSStepUpWithPromptLogin(t *testing.T) {
	e, out := newSMSEnv(t)
	client, secret := e.createClient(map[string]any{
		"authCollection": "bidders", "firstParty": true,
		"scopes": []string{"openid", "offline_access", "phone"},
	})

	b := e.browser()
	r := b.smsLogin(t, out, 1, client, authOpts{scope: "openid phone"})
	_, first := decodeJWT(t, e.mustExchange(client, secret, r)["id_token"].(string))

	time.Sleep(1100 * time.Millisecond) // auth_time has second precision

	// a sensitive action: prompt=login and max_age=0 must ask for a new code
	for name, o := range map[string]authOpts{
		"prompt=login": {scope: "openid phone", extra: url.Values{"prompt": {"login"}}},
		"max_age=0":    {scope: "openid phone", extra: url.Values{"max_age": {"0"}}},
	} {
		if got := b.authorizeSilently(client, o); got.kind != "login" {
			t.Fatalf("%s must show the sign-in page, got %s", name, got.kind)
		}
	}

	r = b.smsLogin(t, out, 2, client, authOpts{scope: "openid phone", extra: url.Values{"prompt": {"login"}}})
	_, second := decodeJWT(t, e.mustExchange(client, secret, r)["id_token"].(string))

	if second["sub"] != first["sub"] {
		t.Fatal("the step-up signed in another account")
	}
	if a, b := first["auth_time"].(float64), second["auth_time"].(float64); b <= a {
		t.Fatalf("auth_time did not move: %v -> %v", a, b)
	}
	if amr, _ := second["amr"].([]any); !slices.Contains(amr, any("sms")) {
		t.Fatalf("step-up amr: %v", second["amr"])
	}
}

func TestSMSSignInPageOffersTheForm(t *testing.T) {
	e, _ := newSMSEnv(t)
	client, _ := e.createClient(map[string]any{"authCollection": "bidders", "firstParty": true})

	b := e.browser()
	reqID, _ := b.startAuthorize(client, authOpts{scope: "openid", extra: url.Values{"login_hint": {bidderPhone}}})
	rec := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	page := rec.Body.String()

	for _, want := range []string{`id="smsPhone"`, `id="smsConsent" class="muted" hidden`, `aria-describedby="smsConsent status"`, `rel="noopener noreferrer"`, `js.sms.consent`, `autocomplete="one-time-code"`, `data-login-hint="&#43;12125550123"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the sign-in page lacks %s", want)
		}
	}
}
