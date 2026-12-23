package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-3 follow-up: a recovery code that staff handed over
// proves nothing about the mailbox, so it replaces the passkeys and no more.
func TestA2StaffRecoveryIsNoTakeover(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)
	dave, err := env.app.FindRecordById("users", orgUserID("dave"))
	if err != nil {
		t.Fatal(err)
	}
	dave.SetVerified(false)
	dave.SetPassword("davepass12345")
	if err := env.app.Save(dave); err != nil {
		t.Fatal(err)
	}

	status, body := env.issue(env.fresh("carol"), "dave", "id_checked", nil)
	code, _ := body["code"].(string)
	if status != http.StatusCreated || code == "" {
		t.Fatalf("issue: %d %v", status, body)
	}
	_, res := env.redeem(code)
	token, _ := res["token"].(string)

	if status, body := resetFinish(t, env.ceremonyEnv, token, newSoftAuthenticator(t, "example.com"), "dave"); status != http.StatusCreated {
		t.Fatalf("enroll: %d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById("users", dave.Id)
	if fresh.Verified() {
		t.Error("a staff recovery marked an address verified that nobody proved")
	}
	if !fresh.ValidatePassword("davepass12345") {
		t.Error("a staff recovery replaced the password")
	}
	if m, err := core.FindOrgMember(env.app, orgP1, dave.Id); err != nil || m == nil {
		t.Errorf("a staff recovery removed the membership: %v", err)
	}
}
