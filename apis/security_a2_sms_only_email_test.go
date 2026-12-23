package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/tools/types"
)

// Security audit 2: in a collection where text message sign-in is the only way
// in, with sign-up on and people allowed to edit their own record, somebody who
// signs up with their number cannot put another person's email on the account.
func TestA2SMSOnlySignUpCannotTakeAnotherPersonsEmail(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)
	env.col.CreateRule = nil
	env.col.UpdateRule = types.Pointer("id = @request.auth.id")
	env.col.PasswordAuth.Enabled = false
	env.col.OTP.Enabled = false
	env.col.OAuth2.Enabled = false
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	_, body := env.request(a2AttackerPhone)
	otpId, _ := body["otpId"].(string)
	_, code := env.waitText(1)

	status, body := env.verify(otpId, code)
	token, _ := body["token"].(string)
	rec, _ := body["record"].(map[string]any)
	id, _ := rec["id"].(string)
	if status != http.StatusOK || token == "" || id == "" {
		t.Fatalf("SMS sign-up failed: %d %v", status, body)
	}

	path := "/api/collections/" + env.col.Name

	// control: the person can edit their own record
	if status, body := env.do(http.MethodPatch, path+"/records/"+id, map[string]any{"emailVisibility": true}, token); status != http.StatusOK {
		t.Fatalf("own update refused, the checks below would prove nothing: %d %v", status, body)
	}

	for name, data := range map[string]map[string]any{
		"email":              {"email": a2VictimEmail},
		"email and verified": {"email": a2VictimEmail, "verified": true},
		"a first password":   {"password": "attacker12345", "passwordConfirm": "attacker12345"},
		"a guessed password": {"password": "attacker12345", "passwordConfirm": "attacker12345", "oldPassword": "attacker12345"},
	} {
		if status, _ := env.do(http.MethodPatch, path+"/records/"+id, data, token); status != http.StatusBadRequest {
			t.Errorf("own update with %s: status %d, want 400", name, status)
		}
	}

	// a new account needs a superuser
	if status, _ := env.do(http.MethodPost, path+"/records", map[string]any{
		"phone": "+12125550178", "email": a2VictimEmail, "password": "attacker12345", "passwordConfirm": "attacker12345",
	}, ""); status/100 == 2 {
		t.Errorf("guest create: status %d, want a refusal", status)
	}

	// The emailed change needs the account password, which nobody knows after
	// an SMS sign-up. So not even the owner of the address can confirm it.
	record, err := env.app.FindRecordById(env.col, id)
	if err != nil {
		t.Fatal(err)
	}
	change, err := record.NewEmailChangeToken(a2VictimEmail)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"", "attacker12345"} {
		if status, _ := env.do(http.MethodPost, path+"/confirm-email-change", map[string]any{"token": change, "password": password}, token); status != http.StatusBadRequest {
			t.Errorf("email change confirmed with password %q: status %d, want 400", password, status)
		}
	}

	record, err = env.app.FindRecordById(env.col, id)
	if err != nil {
		t.Fatal(err)
	}
	if record.Email() != "" || record.Verified() {
		t.Errorf("the account ended with email %q, verified %v", record.Email(), record.Verified())
	}
}
