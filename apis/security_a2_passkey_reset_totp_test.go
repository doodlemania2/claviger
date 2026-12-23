package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-3 follow-up: the TOTP of whoever pre-registered an
// unverified account must not stop the owner of the address.
func TestA2PasskeyResetIgnoresThePreRegisterersTOTP(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	user := a2CeremonyUser(env)
	user.SetVerified(false)
	orgMust(t, env.app.Save(user))
	seedTOTP(t, env.app, user)

	// (verifying an account with a linked identity rotates its token key, which
	// would void the token below for another reason than the one tested)
	links, err := env.app.FindAllExternalAuthsByRecord(user)
	orgMust(t, err)
	for _, l := range links {
		orgMust(t, env.app.Delete(l))
	}

	token, err := user.NewPasskeyResetToken()
	orgMust(t, err)

	status, begin := resetBegin(env, token)
	if status != http.StatusOK {
		t.Fatalf("the owner is locked out: %d %v", status, begin)
	}

	finish := func() int {
		payload := newSoftAuthenticator(t, "example.com").attestation(t, challengeFrom(t, begin), ceremonyAppURL)
		payload["sessionToken"], payload["token"], payload["name"] = sessionTokenFrom(t, begin), token, "owner"
		status, _ := env.do(http.MethodPost, resetFinishURL, payload, "")

		return status
	}

	// verified in between: the TOTP was never asked for, so this session is void
	user = a2CeremonyUser(env)
	user.SetVerified(true)
	orgMust(t, env.app.Save(user))
	if status := finish(); status != http.StatusBadRequest {
		t.Fatalf("a session without a TOTP check reset a verified account: %d", status)
	}
	if on, _ := core.HasActiveTOTP(env.app, user); !on {
		t.Fatal("a verified account lost its TOTP")
	}
	status, body := resetBegin(env, token)
	if status != http.StatusBadRequest {
		t.Fatalf("a verified account skips its TOTP: %d %v", status, body)
	}
	requireTOTPCodeError(t, body, "validation_required")

	user.SetVerified(false)
	orgMust(t, env.app.Save(user))
	if status, begin = resetBegin(env, token); status != http.StatusOK {
		t.Fatalf("begin: %d %v", status, begin)
	}
	if status := finish(); status != http.StatusCreated {
		t.Fatalf("finish: %d", status)
	}
	requireTOTPGone(t, env.app, user)
}

// A link that staff handed over is no proof of the address: the TOTP stays.
func TestA2StaffPasskeyResetStillNeedsTheTOTP(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	user := a2CeremonyUser(env)
	user.SetVerified(false)
	orgMust(t, env.app.Save(user))
	seedTOTP(t, env.app, user)
	token, err := user.NewStaffPasskeyResetToken()
	orgMust(t, err)

	if status, body := resetBegin(env, token); status != http.StatusBadRequest {
		t.Fatalf("%d %v", status, body)
	}
}

func a2CeremonyUser(env *ceremonyEnv) *core.Record {
	env.t.Helper()

	user, err := env.app.FindRecordById("users", ceremonyUserID)
	if err != nil {
		env.t.Fatal(err)
	}

	return user
}

func verifyCeremonyUser(env *ceremonyEnv) {
	env.t.Helper()

	user := a2CeremonyUser(env)
	user.SetVerified(true)
	if err := env.app.Save(user); err != nil {
		env.t.Fatal(err)
	}
}
