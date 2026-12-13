package apis_test

import (
	"net/http"
	"testing"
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
