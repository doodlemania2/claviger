package apis_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/mailer"
	"github.com/doodlemania2/claviger/tools/router"
)

func covEvent(app core.App, method, target string) *core.RequestEvent {
	req := httptest.NewRequest(method, target, nil)

	return &core.RequestEvent{App: app, Event: router.Event{Request: req, Response: httptest.NewRecorder()}}
}

func covStatus(t testing.TB, err error) int {
	t.Helper()

	var ae *router.ApiError
	if !errors.As(err, &ae) {
		t.Fatalf("expected an ApiError, got %v", err)
	}

	return ae.Status
}

func covUserRecord(t testing.TB, env *ceremonyEnv) *core.Record {
	t.Helper()

	r, err := env.app.FindAuthRecordByEmail("users", ceremonyIdentity)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

func covRawPost(env *ceremonyEnv, url, raw, token string) *httptest.ResponseRecorder {
	return covDo(env.mux, http.MethodPost, url, raw, token)
}

func TestSignInAge(t *testing.T) {
	env := newCeremonyEnv(t)
	_ = totpBearer(t, env, "users", ceremonyIdentity)

	var sid string
	if err := env.app.ConcurrentDB().NewQuery("SELECT [[id]] FROM {{" + core.CollectionNameSessions + "}} ORDER BY [[created]] DESC LIMIT 1").Row(&sid); err != nil {
		t.Fatal(err)
	}

	e := covEvent(env.app, http.MethodPost, "/x")

	if _, ok := apis.SignInAgeForTest(e); ok {
		t.Fatal("a token with no session has no sign-in age")
	}

	apis.SetSessionIdForTest(e, "no-such-session")

	if _, ok := apis.SignInAgeForTest(e); ok {
		t.Fatal("a session that cannot be read has no sign-in age")
	}

	apis.SetSessionIdForTest(e, sid)

	age, ok := apis.SignInAgeForTest(e)
	if !ok || age < -time.Minute || age > time.Minute {
		t.Fatalf("a real sign-in must report its age, got %v %v", age, ok)
	}

	for _, method := range []string{core.SessionAuthMethodRefresh, core.SessionAuthMethodOther, ""} {
		if _, err := env.app.DB().NewQuery("UPDATE {{" + core.CollectionNameSessions + "}} SET [[authMethod]] = {:m} WHERE [[id]] = {:id}").
			Bind(map[string]any{"m": method, "id": sid}).Execute(); err != nil {
			t.Fatal(err)
		}

		if _, ok := apis.SignInAgeForTest(e); ok {
			t.Errorf("a session made by %q is not a real sign-in", method)
		}
	}
}

func TestPasskeyEnrolmentProofBranches(t *testing.T) {
	t.Run("an unreadable body is a 400", func(t *testing.T) {
		env := newCeremonyEnv(t)
		bearer := totpBearer(t, env, "users", ceremonyIdentity)

		if rec := covRawPost(env, registerBeginURL, `{"password":`, bearer); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("a TOTP state that cannot be loaded is a 500, not a pass", func(t *testing.T) {
		env := newCeremonyEnv(t)
		bearer := totpBearer(t, env, "users", ceremonyIdentity)

		if _, err := env.app.DB().NewQuery("DROP TABLE {{" + core.CollectionNameTOTPs + "}}").Execute(); err != nil {
			t.Fatal(err)
		}

		if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusInternalServerError {
			t.Fatalf("got %d %v", s, b)
		}

		rec := covUserRecord(t, env)
		if _, err := apis.EnrolActiveTOTPForTest(covEvent(env.app, http.MethodPost, "/x"), rec); covStatus(t, err) != http.StatusInternalServerError {
			t.Fatalf("expected a 500, got %v", err)
		}
	})

	t.Run("a pending TOTP enrolment asks for no code", func(t *testing.T) {
		env := newCeremonyEnv(t)
		bearer := totpBearer(t, env, "users", ceremonyIdentity)

		if s, b := env.do(http.MethodPost, totpURL("users", "totp/begin"), map[string]any{"password": totpPassword}, bearer); s != http.StatusOK {
			t.Fatalf("begin: %d %v", s, b)
		}

		if tt, err := apis.EnrolActiveTOTPForTest(covEvent(env.app, http.MethodPost, "/x"), covUserRecord(t, env)); err != nil || tt != nil {
			t.Fatalf("a pending enrolment is not active: %v %v", tt, err)
		}

		if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{}, bearer); s != http.StatusOK {
			t.Fatalf("got %d %v", s, b)
		}
	})

	t.Run("an account that has a passkey but cannot use a password needs a step-up", func(t *testing.T) {
		env := newCeremonyEnv(t)
		bearer := totpBearer(t, env, "users", ceremonyIdentity)
		registerPasskey(t, env, newSoftAuthenticator(t, "example.com"), "first")

		col, err := env.app.FindCollectionByNameOrId("users")
		if err != nil {
			t.Fatal(err)
		}

		col.PasswordAuth.Enabled = false
		if err := env.app.Save(col); err != nil {
			t.Fatal(err)
		}

		s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"password": totpPassword}, bearer)
		if s != http.StatusForbidden || !strings.Contains(covFlatten(b), apis.StepUpRequiredCode) {
			t.Fatalf("expected the step-up 403, got %d %v", s, b)
		}
	})

	t.Run("the TOTP guess budget of the account runs out", func(t *testing.T) {
		env := newCeremonyEnv(t)
		bearer := totpBearer(t, env, "users", ceremonyIdentity)
		_, _ = totpEnroll(t, env, "users", bearer)

		for i := 0; i < 5; i++ {
			if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"totpCode": "000000"}, bearer); s != http.StatusBadRequest {
				t.Fatalf("guess %d: %d %v", i, s, b)
			}
		}

		if s, b := env.do(http.MethodPost, registerBeginURL, map[string]any{"totpCode": "000000"}, bearer); s != http.StatusTooManyRequests {
			t.Fatalf("the sixth guess must be refused, got %d %v", s, b)
		}
	})
}

func covFlatten(m map[string]any) string {
	var sb strings.Builder

	var walk func(v any)

	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, vv := range x {
				sb.WriteString(k + " ")
				walk(vv)
			}
		case string:
			sb.WriteString(x + " ")
		}
	}
	walk(m)

	return sb.String()
}

// A backup code that matches but cannot be spent (the write fails) is an
// internal error, never a verdict, and does not charge the attempt.
func TestSecondFactorVerifyFailureIsInternalAndNotCharged(t *testing.T) {
	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	_, codes := totpEnroll(t, env, "users", bearer)

	rec := covUserRecord(t, env)

	tt, err := apis.EnrolActiveTOTPForTest(covEvent(env.app, http.MethodPost, "/x"), rec)
	if err != nil || tt == nil {
		t.Fatalf("expected an active TOTP: %v %v", tt, err)
	}

	tests.SkipOnPostgres(t, "injects a write failure with a SQLite trigger (no Postgres equivalent)")

	if _, err := env.app.DB().NewQuery("CREATE TRIGGER cov_block_totp BEFORE UPDATE ON {{" + core.CollectionNameTOTPs + "}} " +
		"BEGIN SELECT RAISE(ABORT, 'write blocked'); END").Execute(); err != nil {
		t.Fatal(err)
	}

	// more calls than the budget of 5: each is an internal error, none a charged guess
	for i := 0; i < 8; i++ {
		e := covEvent(env.app, http.MethodPost, "/x")
		if got := covStatus(t, apis.CheckEnrolTOTPForTest(e, rec, tt, codes[0])); got != http.StatusInternalServerError {
			t.Fatalf("enrol call %d: %d", i, got)
		}

		e = covEvent(env.app, http.MethodPost, "/x")
		if got := covStatus(t, apis.RequireResetSecondFactorForTest(e, rec, codes[0])); got != http.StatusInternalServerError {
			t.Fatalf("reset call %d: %d", i, got)
		}
	}
}

func TestRequireResetSecondFactorBranches(t *testing.T) {
	env := newCeremonyEnv(t)
	bearer := totpBearer(t, env, "users", ceremonyIdentity)
	rec := covUserRecord(t, env)
	ev := func() *core.RequestEvent { return covEvent(env.app, http.MethodPost, "/x") }

	if err := apis.RequireResetSecondFactorForTest(ev(), rec, ""); err != nil {
		t.Fatalf("no TOTP at all: %v", err)
	}

	if s, b := env.do(http.MethodPost, totpURL("users", "totp/begin"), map[string]any{"password": totpPassword}, bearer); s != http.StatusOK {
		t.Fatalf("begin: %d %v", s, b)
	}

	if err := apis.RequireResetSecondFactorForTest(ev(), rec, ""); err != nil {
		t.Fatalf("a pending (unconfirmed) TOTP must not gate the reset: %v", err)
	}

	if _, err := env.app.DB().NewQuery("DROP TABLE {{" + core.CollectionNameTOTPs + "}}").Execute(); err != nil {
		t.Fatal(err)
	}

	if got := covStatus(t, apis.RequireResetSecondFactorForTest(ev(), rec, "")); got != http.StatusInternalServerError {
		t.Fatalf("an unreadable TOTP state is a 500, got %d", got)
	}
}

func TestProofAttemptBudgets(t *testing.T) {
	env := newCeremonyEnv(t)
	rec := covUserRecord(t, env)

	t.Run("the address budget refuses and gives the account slot back", func(t *testing.T) {
		const ip = "198.51.100.7"

		for i := 0; i < 100; i++ {
			if !apis.ProofAddressAllowForTest(env.app, "pkaddr", ip) {
				t.Fatalf("slot %d refused early", i)
			}
		}

		e := covEvent(env.app, http.MethodPost, "/x")
		e.Request.RemoteAddr = ip + ":4000"

		if got := covStatus(t, apis.ReserveProofAttemptForTest(e, "pkaddr", rec)); got != http.StatusTooManyRequests {
			t.Fatalf("got %d", got)
		}

		// the refused attempt must not have kept a slot of the account: five
		// attempts from another address still fit
		for i := 0; i < 5; i++ {
			other := covEvent(env.app, http.MethodPost, "/x")
			other.Request.RemoteAddr = "198.51.100.8:4000"

			if err := apis.ReserveProofAttemptForTest(other, "pkaddr", rec); err != nil {
				t.Fatalf("attempt %d from another address: %v", i, err)
			}
		}
	})

	t.Run("old counters are cleaned once a minute", func(t *testing.T) {
		before := apis.ProofCleanedForTest(env.app, "pkclean")

		apis.AgeProofLimitsForTest(env.app, "pkclean")

		// the next lookup runs the cleanup and stamps the time
		if after := apis.ProofCleanedForTest(env.app, "pkclean"); !after.After(before) {
			t.Fatalf("cleanup not stamped: %v then %v", before, after)
		}
	})
}

func TestPasskeyAddedNoticeFailureDoesNotFailRegistration(t *testing.T) {
	env := newCeremonyEnv(t)
	rec := covUserRecord(t, env)

	wcCol, err := env.app.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
	if err != nil {
		t.Fatal(err)
	}

	wc := &core.WebAuthnCredential{}
	wc.SetProxyRecord(core.NewRecord(wcCol))
	wc.SetName("laptop")

	failing := &failMailApp{TestApp: env.app, sent: make(chan struct{}, 1)}

	e := covEvent(failing, http.MethodPost, "/x")
	if err := apis.WebAuthnRegisteredResponseForTest(e, rec, wc); err != nil {
		t.Fatal(err)
	}

	if e.Response.(*httptest.ResponseRecorder).Code != http.StatusCreated {
		t.Fatalf("status %d", e.Response.(*httptest.ResponseRecorder).Code)
	}

	select {
	case <-failing.sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the notice was never attempted")
	}

	// let the goroutine log the failure
	time.Sleep(200 * time.Millisecond)
}

type failMailApp struct {
	*tests.TestApp
	sent chan struct{}
}

type failMailer struct{ sent chan struct{} }

func (m failMailer) Send(*mailer.Message) error {
	select {
	case m.sent <- struct{}{}:
	default:
	}

	return errors.New("smtp down")
}

func (a *failMailApp) NewMailClient() mailer.Mailer { return failMailer{a.sent} }

func TestWebAuthnSessionStoreEvictsOldestAtTheCap(t *testing.T) {
	env := newCeremonyEnv(t)

	first := apis.StoreWebAuthnSessionForTest(env.app, "r0")
	for i := 1; i < apis.WebAuthnSessionMaxEntriesForTest; i++ {
		apis.StoreWebAuthnSessionForTest(env.app, "r")
	}

	if n := apis.CountWebAuthnSessionsForTest(env.app); n != apis.WebAuthnSessionMaxEntriesForTest {
		t.Fatalf("count %d", n)
	}

	apis.StoreWebAuthnSessionForTest(env.app, "overflow")

	if n := apis.CountWebAuthnSessionsForTest(env.app); n > apis.WebAuthnSessionMaxEntriesForTest {
		t.Fatalf("the store grew past its cap: %d", n)
	}

	if apis.HasWebAuthnSessionForTest(env.app, first) {
		t.Fatal("the oldest session must be evicted to make room")
	}
}
