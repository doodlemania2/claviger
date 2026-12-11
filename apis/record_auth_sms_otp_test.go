package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/sms"
)

// smsEnv is a test app with a "bidders" collection that signs in by text
// message only (US numbers), and a fake SMS sender.
type smsEnv struct {
	*ceremonyEnv
	fake *fakeSMS
	col  *core.Collection
}

func newSMSEnv(t *testing.T, signUp bool) *smsEnv {
	t.Helper()

	env := newCeremonyEnv(t)

	col := core.NewAuthCollection("bidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
	col.AddIndex("idx_bidders_phone", true, "phone", "phone != ''")
	col.PasswordAuth.Enabled = false
	col.SMSOTP = core.SMSOTPConfig{
		Enabled:        true,
		PhoneField:     "phone",
		VerifiedField:  "phoneVerified",
		AllowedRegions: []string{"US"},
		SignUp:         signUp,
	}
	if err := env.app.Save(col); err != nil {
		t.Fatalf("bidders collection: %v", err)
	}

	f := &fakeSMS{}
	env.app.Store().Set(core.SMSSenderStoreKey, sms.Sender(f))

	return &smsEnv{ceremonyEnv: env, fake: f, col: col}
}

func (env *smsEnv) addBidder(phone string) *core.Record {
	env.t.Helper()

	r := core.NewRecord(env.col)
	r.Set("phone", phone)
	r.SetRandomPassword()
	if err := env.app.Save(r); err != nil {
		env.t.Fatalf("bidder: %v", err)
	}

	return r
}

func (env *smsEnv) request(phone string) (int, map[string]any) {
	env.t.Helper()
	return env.do(http.MethodPost, "/api/collections/bidders/request-sms-otp", map[string]any{"phone": phone}, "")
}

func (env *smsEnv) verify(otpId, code string) (int, map[string]any) {
	env.t.Helper()
	return env.do(http.MethodPost, "/api/collections/bidders/auth-with-sms-otp", map[string]any{"otpId": otpId, "code": code}, "")
}

// waitText waits for the n-th text (the send runs in the background) and
// returns it with the code read from it.
func (env *smsEnv) waitText(n int) (sms.Message, string) {
	env.t.Helper()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if msgs := env.fake.messages(); len(msgs) >= n {
			m := msgs[n-1]
			return m, strings.Fields(m.Body)[0]
		}
		time.Sleep(10 * time.Millisecond)
	}

	env.t.Fatalf("expected %d text message(s), got %d", n, len(env.fake.messages()))
	return sms.Message{}, ""
}

// noText checks that nothing is sent (after giving a send time to happen).
func (env *smsEnv) noText() {
	env.t.Helper()

	time.Sleep(100 * time.Millisecond)
	if n := len(env.fake.messages()); n != 0 {
		env.t.Fatalf("expected no text message, got %d", n)
	}
}

func TestSMSOTPSignInKnownNumber(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	bidder := env.addBidder("+12125550123")

	// a national number is read in the first allowed region
	status, body := env.request("(212) 555-0123")
	if status != http.StatusOK || body["otpId"] == nil {
		t.Fatalf("request: %d %v", status, body)
	}
	otpId := body["otpId"].(string)

	msg, code := env.waitText(1)
	if msg.To != "+12125550123" {
		t.Fatalf("sent to %q", msg.To)
	}
	if len(code) != 6 || !strings.Contains(msg.Body, "#"+code) {
		t.Fatalf("message %q: expected a 6 digit code and the autofill line", msg.Body)
	}

	if status, _ := env.verify(otpId, "000000x"); status != http.StatusBadRequest {
		t.Fatalf("wrong code: %d", status)
	}

	status, body = env.verify(otpId, code)
	if status != http.StatusOK || body["token"] == nil {
		t.Fatalf("verify: %d %v", status, body)
	}
	if rec, _ := body["record"].(map[string]any); rec["id"] != bidder.Id {
		t.Fatalf("signed in as %v, want %s", body["record"], bidder.Id)
	}

	fresh, _ := env.app.FindRecordById(env.col, bidder.Id)
	if !fresh.GetBool("phoneVerified") {
		t.Fatal("the number was not marked verified")
	}

	// single use
	if status, _ := env.verify(otpId, code); status != http.StatusBadRequest {
		t.Fatalf("reused code: %d", status)
	}
}

func TestSMSOTPDomainBoundLine(t *testing.T) {
	t.Parallel()

	off := false
	for _, tc := range []struct {
		name    string
		opt     *bool
		hasLine bool
	}{
		{"unset keeps the line", nil, true},
		{"true keeps the line", func() *bool { v := true; return &v }(), true},
		{"false leaves it out", &off, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newSMSEnv(t, false)
			env.addBidder("+12125550123")
			env.app.Settings().Meta.AppURL = "https://sso.example.com"

			col, err := env.app.FindCollectionByNameOrId("bidders")
			if err != nil {
				t.Fatal(err)
			}
			col.SMSOTP.DomainBound = tc.opt
			if err := env.app.Save(col); err != nil {
				t.Fatalf("save: %v", err)
			}

			if status, body := env.request("+12125550123"); status != http.StatusOK {
				t.Fatalf("request: %d %v", status, body)
			}

			msg, code := env.waitText(1)
			hasLine := strings.Contains(msg.Body, "@sso.example.com #"+code)
			if hasLine != tc.hasLine {
				t.Fatalf("message %q: domain-bound line present=%v, want %v", msg.Body, hasLine, tc.hasLine)
			}
			if !strings.HasPrefix(msg.Body, code+" is your ") {
				t.Fatalf("message %q lost its first line", msg.Body)
			}
		})
	}
}

func TestSMSOTPUnknownNumberWithoutSignUp(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	status, body := env.request("+12125550199")
	if status != http.StatusOK || body["otpId"] == nil {
		t.Fatalf("an unknown number must get the same answer: %d %v", status, body)
	}
	env.noText()

	if status, _ := env.verify(body["otpId"].(string), "123456"); status != http.StatusBadRequest {
		t.Fatalf("verify of a fake id: %d", status)
	}
}

func TestSMSOTPSignUpCreatesTheAccountOnce(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	signIn := func(n int) string {
		status, body := env.request("+14155550123")
		if status != http.StatusOK {
			t.Fatalf("request %d: %d %v", n, status, body)
		}
		_, code := env.waitText(n)
		status, body = env.verify(body["otpId"].(string), code)
		if status != http.StatusOK {
			t.Fatalf("verify %d: %d %v", n, status, body)
		}
		return body["record"].(map[string]any)["id"].(string)
	}

	first := signIn(1)
	if first == "" {
		t.Fatal("no account")
	}

	rec, err := env.app.FindRecordById(env.col, first)
	if err != nil || rec.GetString("phone") != "+14155550123" || !rec.GetBool("phoneVerified") || rec.Email() != "" {
		t.Fatalf("created account: %v %v", rec, err)
	}

	if second := signIn(2); second != first {
		t.Fatalf("the second sign-in made another account: %s != %s", second, first)
	}

	if n, _ := env.app.CountRecords(env.col); n != 1 {
		t.Fatalf("%d accounts, want 1", n)
	}
}

func TestSMSOTPRegionsAndBadNumbers(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	for _, phone := range []string{"+18765550123", "+19005550123", "+447700900123"} {
		status, body := env.request(phone)
		if status != http.StatusBadRequest || !strings.Contains(toJSON(body), "validation_sms_otp_region") {
			t.Fatalf("%s: %d %v", phone, status, body)
		}
	}

	for _, phone := range []string{"", "hello", "555-0123", "+1"} {
		status, body := env.request(phone)
		if status != http.StatusBadRequest || !strings.Contains(toJSON(body), "validation_invalid_phone") {
			t.Fatalf("%q: %d %v", phone, status, body)
		}
	}

	env.noText()
}

func TestSMSOTPPerNumberLimit(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	for i := 1; i <= 3; i++ {
		if status, body := env.request("+12125550123"); status != http.StatusOK {
			t.Fatalf("request %d: %d %v", i, status, body)
		}
	}

	if status, _ := env.request("+12125550123"); status != http.StatusTooManyRequests {
		t.Fatalf("4th request in 15 minutes: %d, want 429", status)
	}

	// another number is not affected
	if status, _ := env.request("+12125550124"); status != http.StatusOK {
		t.Fatalf("another number: %d", status)
	}
}

func TestSMSOTPNewCodeReplacesTheOld(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	oldId := body["otpId"].(string)
	_, oldCode := env.waitText(1)

	_, body = env.request("+12125550123")
	newId := body["otpId"].(string)
	_, newCode := env.waitText(2)

	if status, _ := env.verify(oldId, oldCode); status != http.StatusBadRequest {
		t.Fatalf("the replaced code still works: %d", status)
	}
	if status, _ := env.verify(newId, newCode); status != http.StatusOK {
		t.Fatalf("the new code: %d", status)
	}
}

func TestSMSOTPWrongCodesEndTheCode(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	for i := 0; i < 5; i++ {
		env.verify(otpId, "999999x")
	}

	if status, _ := env.verify(otpId, code); status != http.StatusBadRequest && status != http.StatusTooManyRequests {
		t.Fatalf("the right code after 5 wrong ones: %d", status)
	}
}

func TestSMSOTPNumberChangedAfterSend(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	bidder := env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	_, code := env.waitText(1)

	bidder, _ = env.app.FindRecordById(env.col, bidder.Id)
	bidder.Set("phone", "+12125550177")
	if err := env.app.Save(bidder); err != nil {
		t.Fatal(err)
	}

	if status, _ := env.verify(body["otpId"].(string), code); status != http.StatusBadRequest {
		t.Fatalf("a code for the old number signed in: %d", status)
	}
}

func TestSMSOTPOffAndUnconfigured(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	// no sender configured
	env.app.Store().Remove(core.SMSSenderStoreKey)
	if status, _ := env.request("+12125550123"); status != http.StatusServiceUnavailable {
		t.Fatalf("without a sender: %d, want 503", status)
	}

	// the option off
	env.col.SMSOTP.Enabled = false
	env.col.PasswordAuth.Enabled = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	if status, _ := env.request("+12125550123"); status != http.StatusForbidden {
		t.Fatalf("option off: %d", status)
	}

	// another collection never had it
	if status, _ := env.do(http.MethodPost, "/api/collections/users/request-sms-otp", map[string]any{"phone": "+12125550123"}, ""); status != http.StatusForbidden {
		t.Fatalf("users: %d", status)
	}
}

func TestSMSOTPAuthMethods(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	_, body := env.do(http.MethodGet, "/api/collections/bidders/auth-methods", nil, "")
	s, _ := body["smsOtp"].(map[string]any)
	if s == nil || s["enabled"] != true || s["signUp"] != true || s["length"] != float64(6) {
		t.Fatalf("bidders auth-methods: %v", body)
	}

	_, body = env.do(http.MethodGet, "/api/collections/users/auth-methods", nil, "")
	if _, ok := body["smsOtp"]; ok {
		t.Fatalf("users auth-methods must not mention smsOtp: %v", body)
	}
}

func TestSMSOTPAuthMethodsCarryTheConsentOptions(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	_, body := env.do(http.MethodGet, "/api/collections/bidders/auth-methods", nil, "")
	s, _ := body["smsOtp"].(map[string]any)
	for _, k := range []string{"termsUrl", "privacyUrl"} {
		if _, ok := s[k]; ok {
			t.Fatalf("%s must be absent when unset: %v", k, s)
		}
	}
	appName := env.app.Settings().Meta.AppName
	if appName == "" || s["senderName"] != appName {
		t.Fatalf("senderName must fall back to the app name %q: %v", appName, s)
	}

	// links only: the sender still falls back to the app name
	env.col.SMSOTP.TermsURL = "https://example.com/terms"
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	_, body = env.do(http.MethodGet, "/api/collections/bidders/auth-methods", nil, "")
	s, _ = body["smsOtp"].(map[string]any)
	if s["senderName"] != appName || s["termsUrl"] != "https://example.com/terms" {
		t.Fatalf("links only: %v", s)
	}
	env.col.SMSOTP.TermsURL = ""

	env.col.SMSOTP.SenderName = "  Example Co "
	env.col.SMSOTP.TermsURL = "https://example.com/terms"
	env.col.SMSOTP.PrivacyURL = "https://example.com/privacy"
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	_, body = env.do(http.MethodGet, "/api/collections/bidders/auth-methods", nil, "")
	s, _ = body["smsOtp"].(map[string]any)
	if s["senderName"] != "Example Co" || s["termsUrl"] != "https://example.com/terms" || s["privacyUrl"] != "https://example.com/privacy" {
		t.Fatalf("consent options: %v", s)
	}
}
