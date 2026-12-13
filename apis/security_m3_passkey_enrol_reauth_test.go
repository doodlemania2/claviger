package apis_test

import (
	"net/http"
	"testing"
	"time"
)

const registerBeginURL = "/api/collections/users/auth-with-webauthn/register-begin"

// M3: adding a passkey on top of an existing one, or on a TOTP-enrolled
// account, needs fresh proof. The first passkey of a plain account stays free.
func TestPasskeyEnrolmentNeedsReauthWhenAccountHasPasskeys(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	registerPasskey(t, env, newSoftAuthenticator(t, "example.com"), "first") // first passkey: no proof needed

	bearer := totpBearer(t, env, "users", ceremonyIdentity)

	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusBadRequest && s != http.StatusForbidden {
		t.Fatalf("plain session adding a 2nd passkey: expected 400/403, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": "wrong-password"}, bearer); s != http.StatusBadRequest {
		t.Fatalf("wrong password: expected 400, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword}, bearer); s != http.StatusOK {
		t.Fatalf("correct password: expected 200, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, userTokenAt(t, env, time.Now())); s != http.StatusOK {
		t.Fatalf("fresh passkey session: expected 200, got %d (%v)", s, b)
	}
}

func TestPasskeyEnrolmentNeedsTOTPCodeWhenEnrolled(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	secret, _ := totpEnroll(t, env, "users", bearer)

	// first passkey, but TOTP is on: a stolen session must not mint a TOTP-exempt credential
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusBadRequest {
		t.Fatalf("no code: expected 400, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"totpCode": "000000"}, bearer); s != http.StatusBadRequest {
		t.Fatalf("wrong code: expected 400, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"totpCode": totpCode(t, secret, 1)}, bearer); s != http.StatusOK {
		t.Fatalf("valid code: expected 200, got %d (%v)", s, b)
	}
}
