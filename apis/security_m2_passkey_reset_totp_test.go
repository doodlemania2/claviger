package apis_test

import (
	"net/http"
	"testing"
)

// M2: an emailed passkey-reset token proves only control of the mailbox, so an
// account with an enrolled TOTP must also present a TOTP or backup code.
func TestPasskeyResetRequiresTOTPWhenEnrolled(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	verifyCeremonyUser(env) // an unverified account is taken over instead
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	secret, backup := totpEnroll(t, env, "users", bearer)

	token, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}

	// no code: refused
	if s, b := resetBegin(env, token); s != http.StatusBadRequest {
		t.Fatalf("begin without a code: expected 400, got %d (%v)", s, b)
	} else {
		requireTOTPCodeError(t, b, "validation_required")
	}
	// wrong code: refused
	if s, b := env.do(http.MethodPost, resetBeginURL, map[string]any{"token": token, "totpCode": "000000"}, ""); s != http.StatusBadRequest {
		t.Fatalf("begin with a wrong code: expected 400, got %d (%v)", s, b)
	} else {
		requireTOTPCodeError(t, b, "validation_invalid_totp")
	}
	if rows := passkeyCredentialRows(t, env, ceremonyUserID); len(rows) != 0 {
		t.Fatalf("no credential may exist yet, got %d", len(rows))
	}

	// a session from an authenticated register-begin (no TOTP proof for the
	// reset) must not be finishable through the reset route
	status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-begin", map[string]any{"totpCode": totpCode(t, secret, 0)}, bearer)
	if status == http.StatusOK {
		auth := newSoftAuthenticator(t, "example.com")
		payload := auth.attestation(t, challengeFrom(t, body), ceremonyAppURL)
		payload["sessionToken"] = sessionTokenFrom(t, body)
		payload["token"] = token
		if s, b := env.do(http.MethodPost, resetFinishURL, payload, ""); s == http.StatusCreated {
			t.Fatalf("a non-reset session must not finish the reset: %d (%v)", s, b)
		}
	}

	// valid TOTP code: the whole flow succeeds
	auth := newSoftAuthenticator(t, "example.com")
	s, b := env.do(http.MethodPost, resetBeginURL, map[string]any{"token": token, "totpCode": totpCode(t, secret, 1)}, "")
	if s != http.StatusOK {
		t.Fatalf("begin with a valid code: expected 200, got %d (%v)", s, b)
	}
	payload := auth.attestation(t, challengeFrom(t, b), ceremonyAppURL)
	payload["sessionToken"] = sessionTokenFrom(t, b)
	payload["token"] = token
	if s, b := env.do(http.MethodPost, resetFinishURL, payload, ""); s != http.StatusCreated {
		t.Fatalf("finish: expected 201, got %d (%v)", s, b)
	}

	// a backup code works too
	token2, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}
	if s, b := env.do(http.MethodPost, resetBeginURL, map[string]any{"token": token2, "totpCode": backup[0]}, ""); s != http.StatusOK {
		t.Fatalf("begin with a backup code: expected 200, got %d (%v)", s, b)
	}
}

// accounts without TOTP keep the plain email-link flow
func TestPasskeyResetWithoutTOTPUnchanged(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	token, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}
	if s, b := resetFinish(t, env, token, newSoftAuthenticator(t, "example.com"), "x"); s != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%v)", s, b)
	}
}

// requireTOTPCodeError asserts the error contract the hosted passkey reset page
// (apis/account_pages.go) reads: data.totpCode.code tells "a code is needed"
// from "the code is wrong".
func requireTOTPCodeError(t testing.TB, body map[string]any, want string) {
	t.Helper()

	data, _ := body["data"].(map[string]any)
	field, _ := data["totpCode"].(map[string]any)
	if got, _ := field["code"].(string); got != want {
		t.Fatalf("data.totpCode.code: expected %q, got %q (%v)", want, got, body)
	}
}
