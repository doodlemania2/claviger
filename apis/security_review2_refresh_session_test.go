package apis_test

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Security review 2 (M3): a refreshable token with no session behind it must
// not become a fresh sign-in by being refreshed (auth-refresh starts a session
// row created now, with the method "refresh").
func TestPasskeyEnrolmentFreshSignInIgnoresRefreshSessions(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	token, err := resetUser(t, env).NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, token); s != http.StatusBadRequest && s != http.StatusForbidden {
		t.Fatalf("session-less token: expected 400/403, got %d (%v)", s, b)
	}

	s, b := env.do(http.MethodPost, "/api/collections/users/auth-refresh", nil, token)
	if s != http.StatusOK {
		t.Fatalf("auth-refresh: %d (%v)", s, b)
	}

	refreshed, _ := b["token"].(string)

	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, refreshed); s != http.StatusBadRequest && s != http.StatusForbidden {
		t.Fatalf("after auth-refresh: expected 400/403, got %d (%v)", s, b)
	}
}

// Security review 2 (M3): an account that has a passkey may have no password
// (SSO, code and SCIM accounts get a random one). The 400 offers the passkey
// step-up next to the password, and a fresh passkey adds the second passkey
// with no password at all.
func TestSecondPasskeyOffersStepUpAndNeedsNoPasswordWithFreshAssertion(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	registerPasskey(t, env, newSoftAuthenticator(t, "example.com"), "first")

	token, err := resetUser(t, env).NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, token)
	if s != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%v)", s, b)
	}

	data, _ := b["data"].(map[string]any)
	pk, _ := data["passkey"].(map[string]any)
	pw, _ := data["password"].(map[string]any)

	if pk["code"] != "passkey_step_up_required" {
		t.Fatalf("the 400 must offer the passkey step-up: %v", data)
	}

	if msg, _ := pw["message"].(string); !strings.Contains(msg, "sign in again with a passkey") {
		t.Fatalf("the password message must name the passkey way in: %q", msg)
	}

	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, userTokenAt(t, env, time.Now())); s != http.StatusOK {
		t.Fatalf("fresh passkey assertion, no password: expected 200, got %d (%v)", s, b)
	}
}

// The hosted page tries the passkey step-up before it asks for a password.
func TestPasskeysPageTriesStepUpBeforePassword(t *testing.T) {
	t.Parallel()

	js, err := os.ReadFile("hosted_assets/passkeys-page.js")
	if err != nil {
		t.Fatal(err)
	}

	src := string(js)
	step := strings.Index(src, "await client().stepUp()")
	form := strings.Index(src, "await askProof(")

	if step < 0 || form < 0 || step > form || !strings.Contains(src, "stepUpFailed") {
		t.Fatal("the page must try the step-up first and fall back to the password form")
	}
}
