package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
	"golang.org/x/oauth2"
)

// Security audit 2 (TDP-1047 follow-up): an account pre-registered with the
// victim's email address and the attacker's own phone number.

const (
	a2VictimEmail   = "victim@example.test"
	a2AttackerPhone = "+12125550177"
)

// newA2SquattedBidder is an unverified account with the victim's address, the
// attacker's number and the attacker's password.
func newA2SquattedBidder(t *testing.T, proved bool) (*smsEnv, *core.Record) {
	t.Helper()

	env := newSMSEnv(t, false)
	env.col.PasswordAuth.Enabled = true
	env.col.OTP.Enabled = true
	env.col.OTP.Duration = 300
	env.col.OTP.Length = 8
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	r := env.addBidderWithEmail(a2AttackerPhone, a2VictimEmail)

	if proved {
		r.Set("phoneVerified", true)
		if err := env.app.Save(r); err != nil {
			t.Fatal(err)
		}
		if err := core.RecordSMSNumberProof(env.app, r); err != nil {
			t.Fatal(err)
		}
	}

	return env, r
}

// a2AttackerSMSSignIn reports whether the attacker still reaches the account
// with a code on their own number.
func a2AttackerSMSSignIn(env *smsEnv, id string) bool {
	env.t.Helper()

	sent := len(env.fake.messages())
	_, body := env.request(a2AttackerPhone)
	otpId, _ := body["otpId"].(string)

	if r, _ := env.app.FindFirstRecordByData(env.col.Id, "phone", a2AttackerPhone); r == nil {
		return false // no account has the number: no text is sent
	}

	_, code := env.waitText(sent + 1)
	status, body := env.verify(otpId, code)
	rec, _ := body["record"].(map[string]any)

	return status == http.StatusOK && rec["id"] == id
}

func a2EmailOTP(env *smsEnv, r *core.Record) (int, map[string]any) {
	env.t.Helper()

	otp := core.NewOTP(env.app)
	otp.SetCollectionRef(r.Collection().Id)
	otp.SetRecordRef(r.Id)
	otp.SetPassword("12345678")
	otp.SetSentTo(r.Email())
	if err := env.app.Save(otp); err != nil {
		env.t.Fatal(err)
	}

	return env.do(http.MethodPost, "/api/collections/"+r.Collection().Name+"/auth-with-otp",
		map[string]any{"otpId": otp.Id, "password": "12345678"}, "")
}

func TestA2EmailTakeoverDropsThePreRegisterersPhone(t *testing.T) {
	t.Parallel()

	// a proved number owns the account: see TestA2FirstProofMatrix
	{
		for name, takeOver := range map[string]func(env *smsEnv, r *core.Record) int{
			"email OTP": func(env *smsEnv, r *core.Record) int {
				status, _ := a2EmailOTP(env, r)
				return status
			},
			"password reset": func(env *smsEnv, r *core.Record) int {
				token, err := r.NewPasswordResetToken()
				if err != nil {
					env.t.Fatal(err)
				}
				status, _ := env.do(http.MethodPost, "/api/collections/bidders/confirm-password-reset", map[string]any{
					"token": token, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
				}, "")
				return status
			},
		} {
			env, r := newA2SquattedBidder(t, false)

			if status := takeOver(env, r); status/100 != 2 {
				t.Fatalf("%s: the owner could not take the account over: %d", name, status)
			}

			if a2AttackerSMSSignIn(env, r.Id) {
				t.Errorf("%s: the attacker still signs in to the owner's account by text message", name)
			}

			if fresh, _ := env.app.FindRecordById(env.col, r.Id); fresh.Email() != a2VictimEmail {
				t.Errorf("%s: the owner's email is now %q", name, fresh.Email())
			}
		}
	}
}

func TestA2OAuth2TakeoverDropsThePreRegisterersPhone(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, false)

	auth.Providers["test_a2"] = func() auth.Provider {
		return &oauth2MockProvider{
			AuthUser: &auth.AuthUser{Id: "owner_id", Email: a2VictimEmail},
			Token:    &oauth2.Token{AccessToken: "abc"},
		}
	}
	env.col.OAuth2.Enabled = true
	env.col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_a2", ClientId: "123", ClientSecret: "456"}}
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	status, body := env.do(http.MethodPost, "/api/collections/bidders/auth-with-oauth2",
		map[string]any{"provider": "test_a2", "code": "123", "redirectURL": "https://example.com"}, "")
	if status != http.StatusOK {
		t.Fatalf("owner sign-in: %d %v", status, body)
	}

	if a2AttackerSMSSignIn(env, r.Id) {
		t.Fatal("the attacker still signs in to the owner's account by text message")
	}
}

// Someone signed in to the account proves both: they keep their number.
func TestA2EmailCodeOfASignedInOwnerKeepsThePhone(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, true)

	token, err := r.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	otp := core.NewOTP(env.app)
	otp.SetCollectionRef(env.col.Id)
	otp.SetRecordRef(r.Id)
	otp.SetPassword("12345678")
	otp.SetSentTo(r.Email())
	if err := env.app.Save(otp); err != nil {
		t.Fatal(err)
	}

	if status, body := env.do(http.MethodPost, "/api/collections/bidders/auth-with-otp",
		map[string]any{"otpId": otp.Id, "password": "12345678"}, token); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}

	if fresh, _ := env.app.FindRecordById(env.col, r.Id); fresh.GetString("phone") != a2AttackerPhone || !fresh.GetBool("phoneVerified") {
		t.Fatal("a signed-in owner lost their own number")
	}
}

// A phone field that cannot be empty: the takeover still works, the number stays.
func TestA2EmailTakeoverWithARequiredPhone(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, false)
	env.col.Fields.GetByName("phone").(*core.TextField).Required = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	if status, body := a2EmailOTP(env, r); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.GetString("phone") != a2AttackerPhone || !fresh.Verified() {
		t.Fatal("unexpected account state")
	}

	// the kept number signs nobody in and wipes nothing ...
	if a2AttackerSMSSignIn(env, r.Id) {
		t.Fatal("the attacker signs in with the number that could not be removed")
	}
	if fresh, _ = env.app.FindRecordById(env.col, r.Id); fresh.Email() != a2VictimEmail || !fresh.Verified() {
		t.Fatal("the attacker's code took the account back")
	}

	// ... until the signed-in owner confirms it
	if status, body := a2ConfirmPhone(env, fresh, core.MFAMethodPassword); status != http.StatusOK {
		t.Fatalf("the owner confirms: %d %v", status, body)
	}
	if fresh, _ = env.app.FindRecordById(env.col, r.Id); fresh.Email() != a2VictimEmail || !fresh.GetBool("phoneVerified") {
		t.Fatal("confirming the number changed more than its flag")
	}
	if !a2AttackerSMSSignIn(env, r.Id) {
		t.Fatal("a confirmed number does not sign in")
	}
}
