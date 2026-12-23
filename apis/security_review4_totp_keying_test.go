package apis_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// doFrom is env.do from another client address.
func (env *ceremonyEnv) doFrom(ip, method, url string, body any, authToken string) (int, map[string]any) {
	env.t.Helper()

	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, url, strings.NewReader(string(raw)))
	req.RemoteAddr = ip + ":4000"
	req.Header.Set("content-type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", authToken)
	}

	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)

	decoded := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &decoded)

	return rec.Code, decoded
}

// Review 4: the wrong-code budget of the TOTP checks is per account, so an
// attacker with many addresses cannot guess a 6-digit code; and honest use
// (right values, empty fields) never spends it.
func TestPasskeyResetTOTPBudgetIsPerAccount(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	verifyCeremonyUser(env) // an unverified account is taken over instead
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	secret, _ := totpEnroll(t, env, "users", bearer)

	token, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}

	// empty codes cost nothing, however many
	for i := 0; i < 15; i++ {
		if s, _ := env.doFrom("198.51.100.200", http.MethodPost, resetBeginURL, map[string]any{"token": token}, ""); s != http.StatusBadRequest {
			t.Fatalf("empty code %d: %d", i, s)
		}
	}

	// wrong guesses from a different address each time
	for i := 0; i < 5; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		if s, b := env.doFrom(ip, http.MethodPost, resetBeginURL, map[string]any{"token": token, "totpCode": "000000"}, ""); s != http.StatusBadRequest {
			t.Fatalf("wrong guess %d: expected 400, got %d (%v)", i, s, b)
		}
	}

	// the account is out of attempts: even the right code from a new address waits
	if s, b := env.doFrom("203.0.113.77", http.MethodPost, resetBeginURL, map[string]any{"token": token, "totpCode": totpCode(t, secret, 0)}, ""); s != http.StatusTooManyRequests {
		t.Fatalf("a sixth guess from a sixth address: expected 429, got %d (%v)", s, b)
	}
}

func TestPasskeyResetTOTPRightCodeNeverSpendsTheBudget(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	_, backup := totpEnroll(t, env, "users", bearer)
	if len(backup) < 7 {
		t.Fatalf("need 7 single-use backup codes, have %d", len(backup))
	}

	token, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}

	// more right codes than the budget (each backup code works once)
	for i := 0; i < 7; i++ {
		if s, b := env.do(http.MethodPost, resetBeginURL, map[string]any{"token": token, "totpCode": backup[i]}, ""); s != http.StatusOK {
			t.Fatalf("right code %d: expected 200, got %d (%v)", i, s, b)
		}
	}
}

func TestPasskeyEnrolProofBudgetIsPerAccount(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t) // ceremonyUserToken has no session, so the password is asked

	for i := 0; i < 5; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		if s, b := env.doFrom(ip, http.MethodPost, registerBeginURL, map[string]any{"password": fmt.Sprintf("wrong-guess-%d", i)}, ceremonyUserToken); s != http.StatusBadRequest {
			t.Fatalf("wrong password %d: expected 400, got %d (%v)", i, s, b)
		}
	}
	if s, b := env.doFrom("203.0.113.9", http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword}, ceremonyUserToken); s != http.StatusTooManyRequests {
		t.Fatalf("a sixth guess from a sixth address: expected 429, got %d (%v)", s, b)
	}
}

func TestPasskeyEnrolProofHonestFlowDoesNotBurnTheBudget(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	_, backup := totpEnroll(t, env, "users", bearer)

	// empty fields cost nothing
	for i := 0; i < 3; i++ {
		if s, _ := env.do(http.MethodPost, registerBeginURL, map[string]any{}, ceremonyUserToken); s != http.StatusBadRequest {
			t.Fatalf("empty proof %d: %d", i, s)
		}
	}

	// password and code right, more times than the budget of wrong values
	for i := 0; i < 7; i++ {
		if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword, "totpCode": backup[i]}, ceremonyUserToken); s != http.StatusOK {
			t.Fatalf("honest flow %d: expected 200, got %d (%v)", i, s, b)
		}
	}
}
