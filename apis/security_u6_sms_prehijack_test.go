package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// TDP-1047 U6: an account pre-created with the victim's number by someone else
// must not keep the creator's sessions once the number's owner signs in with a
// code.
func TestSMSOTPFirstVerifiedSignInEndsEarlierSessions(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	empty, own := "", "id = @request.auth.id"
	env.col.PasswordAuth.Enabled = true
	env.col.CreateRule = &empty
	env.col.ViewRule = &own
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	// the attacker registers with their own password and the victim's number
	status, body := env.do(http.MethodPost, "/api/collections/bidders/records", map[string]any{
		"email": "attacker@example.test", "password": "1234567890", "passwordConfirm": "1234567890",
		"phone": "+12125550100",
	}, "")
	if status != http.StatusOK {
		t.Fatalf("pre-create: %d %v", status, body)
	}
	attackerId := body["id"].(string)

	status, body = env.do(http.MethodPost, "/api/collections/bidders/auth-with-password",
		map[string]any{"identity": "attacker@example.test", "password": "1234567890"}, "")
	if status != http.StatusOK {
		t.Fatalf("attacker sign-in: %d %v", status, body)
	}
	attackerToken := body["token"].(string)

	if s, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+attackerId, nil, attackerToken); s != http.StatusOK {
		t.Fatalf("attacker view before the takeover: %d", s)
	}

	// the number's owner signs in with a code
	_, body = env.request("+12125550100")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	status, body = env.verify(otpId, code)
	if status != http.StatusOK {
		t.Fatalf("victim sign-in: %d %v", status, body)
	}
	if rec, _ := body["record"].(map[string]any); rec["id"] != attackerId {
		t.Fatalf("expected the pre-created record, got %v", rec)
	}

	// the creator's password and email are gone
	if st, _ := env.do(http.MethodPost, "/api/collections/bidders/auth-with-password",
		map[string]any{"identity": "attacker@example.test", "password": "1234567890"}, ""); st == http.StatusOK {
		t.Fatal("the pre-creator's password still works")
	}
	if fresh, _ := env.app.FindRecordById(env.col, attackerId); fresh.Email() != "" || fresh.Verified() || !fresh.GetBool("phoneVerified") {
		t.Fatalf("email %q verified %v phoneVerified %v", fresh.Email(), fresh.Verified(), fresh.GetBool("phoneVerified"))
	}

	// the attacker's session must be dead
	if s, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+attackerId, nil, attackerToken); s == http.StatusOK {
		t.Fatal("the pre-creator's token still works after the number was proven by someone else")
	}

	// the victim's own new token works
	if s, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+attackerId, nil, body["token"].(string)); s != http.StatusOK {
		t.Fatalf("the new session: %d", s)
	}

	// a later sign-in finds the number proven and leaves that session alone
	victimToken := body["token"].(string)
	_, body = env.request("+12125550100")
	_, code = env.waitText(2)
	if status, _ := env.verify(body["otpId"].(string), code); status != http.StatusOK {
		t.Fatalf("second sign-in: %d", status)
	}
	if s, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+attackerId, nil, victimToken); s != http.StatusOK {
		t.Fatalf("the session of the first sign-in ended at the second: %d", s)
	}
}

// A returning user (number already proved) keeps password, email and sessions.
func TestSMSOTPReturningVerifiedUserKeepsEverything(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.col.PasswordAuth.Enabled = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	r := env.addBidder("+12125550101")
	r.SetEmail("member@example.test")
	r.SetPassword("1234567890")
	r.Set("phoneVerified", true)
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}
	oldToken, _ := r.NewAuthToken()

	_, body := env.request("+12125550101")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	if st, _ := env.verify(otpId, code); st != http.StatusOK {
		t.Fatalf("sign-in: %d", st)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "member@example.test" || !fresh.ValidatePassword("1234567890") {
		t.Fatal("a returning user lost the email or the password")
	}
	if _, err := env.app.FindAuthRecordByToken(oldToken, core.TokenTypeAuth); err != nil {
		t.Fatalf("a returning user's session ended: %v", err)
	}
}

// With a required email the email is kept (and so is its verified state); the
// password and sessions still go.
func TestSMSOTPFirstSignInKeepsARequiredEmail(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.col.PasswordAuth.Enabled = true
	env.col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	r := env.addBidderWithEmail("+12125550102", "req@example.test")
	_, body := env.request("+12125550102")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	if st, b := env.verify(otpId, code); st != http.StatusOK {
		t.Fatalf("sign-in: %d %v", st, b)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "req@example.test" || fresh.ValidatePassword("1234567890") {
		t.Fatalf("email %q, old password valid %v", fresh.Email(), fresh.ValidatePassword("1234567890"))
	}
}

func (env *smsEnv) addBidderWithEmail(phone, email string) *core.Record {
	env.t.Helper()

	r := core.NewRecord(env.col)
	r.Set("phone", phone)
	r.SetEmail(email)
	r.SetPassword("1234567890")
	if err := env.app.Save(r); err != nil {
		env.t.Fatal(err)
	}

	return r
}
