package apis_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

func (env *ceremonyEnv) verificationToken(t *testing.T) (*core.Record, string) {
	t.Helper()

	u, err := env.app.FindAuthRecordByEmail("users", ceremonyIdentity)
	orgMust(t, err)
	u.SetVerified(false)
	orgMust(t, env.app.Save(u))

	token, err := u.NewVerificationToken()
	orgMust(t, err)

	return u, token
}

// The page that follows offers only what the collection signs people in with.
func TestRejectVerificationSendsTheOwnerToTheRightPage(t *testing.T) {
	for name, tc := range map[string]struct {
		password, passkey bool
		next              string
	}{
		"password": {password: true, passkey: true, next: "/auth/confirm-password-reset/"},
		"passkey":  {passkey: true, next: "/auth/confirm-passkey-reset/"},
		"neither":  {},
	} {
		t.Run(name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			col, err := env.app.FindCollectionByNameOrId("users")
			orgMust(t, err)
			col.PasswordAuth.Enabled, col.WebAuthn.Enabled = tc.password, tc.passkey
			col.OTP.Enabled = true
			orgMust(t, env.app.Save(col))

			_, token := env.verificationToken(t)

			status, body := a2Reject(env, token)
			next, _ := body["next"].(string)

			if status != http.StatusOK || (tc.next == "") != (next == "") || !strings.HasPrefix(next, tc.next) {
				t.Fatalf("%d %v", status, body)
			}
		})
	}
}

func TestRejectVerificationRefusesSuperusers(t *testing.T) {
	env := newCeremonyEnv(t)

	status, body := env.do(http.MethodPost, "/api/collections/_superusers/reject-verification", map[string]any{"token": "x"}, "")
	if status != http.StatusBadRequest || !strings.Contains(body["message"].(string), "superusers") {
		t.Fatalf("%d %v", status, body)
	}
}

// A confirmation that lands between the check and the write wins: the account
// keeps its sign-in.
func TestRejectVerificationLosesToAConfirmationInBetween(t *testing.T) {
	env := newCeremonyEnv(t)
	u, _ := env.verificationToken(t)
	// a linked sign-in would change the token key on confirmation, and that is refused earlier
	links, err := env.app.FindAllExternalAuthsByRecord(u)
	orgMust(t, err)
	for _, l := range links {
		orgMust(t, env.app.Delete(l))
	}
	stale, err := env.app.FindRecordById("users", u.Id)
	orgMust(t, err)

	current, err := env.app.FindRecordById("users", stale.Id)
	orgMust(t, err)
	current.SetVerified(true)
	orgMust(t, env.app.Save(current))

	e := &core.RequestEvent{App: env.app, Event: router.Event{Request: httptest.NewRequest(http.MethodPost, "/", nil)}}

	if err := apis.TakeOverByRejection(e, stale); err == nil || !strings.Contains(err.Error(), "already verified") {
		t.Fatalf("got %v", err)
	}

	after, err := env.app.FindRecordById("users", stale.Id)
	orgMust(t, err)

	if after.TokenKey() != current.TokenKey() {
		t.Error("the account lost its sign-in")
	}
}
