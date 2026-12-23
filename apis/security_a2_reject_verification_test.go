package apis_test

import (
	"net/http"
	"strings"
	"testing"
)

func a2Reject(env *ceremonyEnv, token string) (int, map[string]any) {
	return env.do(http.MethodPost, "/api/collections/users/reject-verification", map[string]any{"token": token}, "")
}

// Security audit 2, A2-1 (verification link): "I did not create this account".
func TestA2RejectVerificationCleansTheAccount(t *testing.T) {
	const next = "/auth/confirm-password-reset/"

	env := newA2OAuth2Env(t, "test_a2_reject", "typed@example.com", false)
	token, err := env.user().NewVerificationToken()
	orgMust(t, err)

	// a mail scanner opens the link: nothing happens
	if status, _ := env.do(http.MethodGet, "/auth/confirm-verification/"+token, nil, ""); status != http.StatusOK {
		t.Fatalf("page: %d", status)
	}
	if status, _ := env.do(http.MethodGet, "/api/collections/users/reject-verification?token="+token, nil, ""); status == http.StatusOK {
		t.Fatal("a GET must do nothing")
	}
	if lost := env.lost(); lost != "" || env.user().Verified() {
		t.Fatalf("a GET changed the account: lost [%s]", lost)
	}

	if status, body := a2Reject(env.ceremonyEnv, token+"x"); status != http.StatusBadRequest {
		t.Fatalf("forged token: %d %v", status, body)
	}

	status, body := a2Reject(env.ceremonyEnv, token)
	path, _ := body["next"].(string)
	if status != http.StatusOK || !strings.HasPrefix(path, next) {
		t.Fatalf("%d %v", status, body)
	}
	if lost := env.lost(); lost != "password, passkeys, TOTP, API keys, memberships" {
		t.Errorf("only lost [%s]", lost)
	}
	if !env.user().Verified() {
		t.Error("the address was proved")
	}

	if status, _ := a2Reject(env.ceremonyEnv, token); status != http.StatusBadRequest {
		t.Errorf("the link worked twice: %d", status)
	}

	if status, body := env.do(http.MethodPost, "/api/collections/users/confirm-password-reset", map[string]any{
		"token": strings.TrimPrefix(path, next), "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
	}, ""); status != http.StatusNoContent {
		t.Fatalf("set a sign-in: %d %v", status, body)
	}
	if !env.user().ValidatePassword("brandnewpass1") {
		t.Error("the owner cannot sign in")
	}
}

// Once an account is verified an old verification link must not empty it.
func TestA2RejectVerificationLeavesAVerifiedAccountAlone(t *testing.T) {
	env := newA2OAuth2Env(t, "test_a2_reject_late", "typed@example.com", false)
	token, err := env.user().NewVerificationToken()
	orgMust(t, err)

	if status, body := env.do(http.MethodPost, "/api/collections/users/confirm-verification", map[string]any{"token": token}, ""); status != http.StatusNoContent {
		t.Fatalf("confirm: %d %v", status, body)
	}
	if status, body := a2Reject(env.ceremonyEnv, token); status != http.StatusBadRequest {
		t.Fatalf("%d %v", status, body)
	}
	if lost := env.lost(); lost != "" {
		t.Errorf("lost [%s]", lost)
	}
}

// An account that a proved number owns keeps everything but the address.
func TestA2RejectVerificationOfAPhoneOwnedAccount(t *testing.T) {
	t.Parallel()

	env, r := newA2SquattedBidder(t, true)
	token, err := r.NewVerificationToken()
	orgMust(t, err)

	status, body := env.do(http.MethodPost, "/api/collections/bidders/reject-verification", map[string]any{"token": token}, "")
	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if status != http.StatusBadRequest || fresh.Email() != "" || !fresh.ValidatePassword("1234567890") {
		t.Fatalf("%d %v, email %q", status, body, fresh.Email())
	}
}

func TestA2RejectVerificationIsRateLimited(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	last := 0
	for range 11 {
		last, _ = a2Reject(env, "not-a-token")
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status %d after 11 requests", last)
	}
}
