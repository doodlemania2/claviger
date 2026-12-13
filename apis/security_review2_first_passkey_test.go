package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// ageSessions makes every session of the test user older.
func ageSessions(t testing.TB, env *ceremonyEnv, by time.Duration) {
	t.Helper()

	created, _ := types.ParseDateTime(time.Now().Add(-by).UTC())
	if _, err := env.app.NonconcurrentDB().NewQuery("UPDATE {{" + core.CollectionNameSessions + "}} SET [[created]] = {:c}").
		Bind(map[string]any{"c": created.String()}).Execute(); err != nil {
		t.Fatal(err)
	}
}

// Review 2 (M3): the first passkey of an account needs the password unless the
// session is a fresh sign-in; a stolen, older session must not plant it.
func TestFirstPasskeyNeedsPasswordUnlessFreshSession(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	// a token with no session behind it (or any session that is old) is not a fresh sign-in
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, ceremonyUserToken); s != http.StatusBadRequest {
		t.Fatalf("token without a session, no password: expected 400, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": "nope-nope"}, ceremonyUserToken); s != http.StatusBadRequest {
		t.Fatalf("wrong password: expected 400, got %d (%v)", s, b)
	}

	bearer := totpBearer(t, env, "users", ceremonyIdentity) // signed in just now
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusOK {
		t.Fatalf("fresh sign-in, no password: expected 200, got %d (%v)", s, b)
	}

	ageSessions(t, env, 10*time.Minute)
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusBadRequest {
		t.Fatalf("10 minute old session, no password: expected 400, got %d (%v)", s, b)
	}
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword}, bearer); s != http.StatusOK {
		t.Fatalf("old session with the password: expected 200, got %d (%v)", s, b)
	}
}

// An account without a usable password (passkey-only or OTP-only collections)
// cannot prove itself with one: it needs a fresh sign-in, and a second passkey
// a fresh passkey.
func TestFirstPasskeyWithoutUsablePasswordNeedsFreshSignIn(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)

	col, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.PasswordAuth.Enabled = false
	col.OTP.Enabled = true
	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	ageSessions(t, env, 10*time.Minute)

	s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword}, bearer)
	if s != http.StatusForbidden || !strings.Contains(strings.ToLower(toJSON(b)), "sign in again") {
		t.Fatalf("old session, no usable password: expected 403 asking to sign in again, got %d (%v)", s, b)
	}

	ageSessions(t, env, time.Second)
	if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusOK {
		t.Fatalf("fresh sign-in on a passwordless collection: expected 200, got %d (%v)", s, b)
	}
}

// A new passkey is announced to the account owner by email.
func TestPasskeyAddedSendsNotice(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	registerPasskey(t, env, newSoftAuthenticator(t, "example.com"), "Work laptop")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && env.app.TestMailer.TotalSend() == 0 {
		time.Sleep(20 * time.Millisecond)
	}

	if env.app.TestMailer.TotalSend() != 1 {
		t.Fatalf("expected 1 notice, got %d", env.app.TestMailer.TotalSend())
	}

	m := env.app.TestMailer.FirstMessage()
	if len(m.To) != 1 || m.To[0].Address != ceremonyIdentity {
		t.Fatalf("notice goes to the account owner, got %v", m.To)
	}
	if !strings.Contains(strings.ToLower(m.Subject), "passkey") || !strings.Contains(m.HTML, "Work laptop") {
		t.Fatalf("notice does not say a passkey was added: %q / %s", m.Subject, m.HTML)
	}
}
