package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/auth"
	"golang.org/x/oauth2"
)

// mintAPIKey stores a key owned by rec, as its owner would have created it
// before an account takeover, and returns the bearer token.
func mintAPIKey(t testing.TB, app core.App, rec *core.Record) string {
	t.Helper()

	key, prefix, hash, err := core.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}

	col, err := app.FindCachedCollectionByNameOrId(core.CollectionNameAPIKeys)
	if err != nil {
		t.Fatal(err)
	}

	row := core.NewRecord(col)
	row.Set("collectionRef", rec.Collection().Id)
	row.Set("recordRef", rec.Id)
	row.Set("name", "squatter")
	row.Set("prefix", prefix)
	row.Set("secretHash", hash)
	row.Set("scopes", []string{core.APIKeyScopeAll})

	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}

	if _, _, err := core.AuthenticateAPIKey(app, key); err != nil {
		t.Fatalf("the key must work before the takeover: %v", err)
	}

	return key
}

// seedTOTP enrolls an enabled TOTP second factor on rec, as a squatter would.
func seedTOTP(t testing.TB, app core.App, rec *core.Record) {
	t.Helper()

	row := core.NewTOTP(app)
	row.SetCollectionRef(rec.Collection().Id)
	row.SetRecordRef(rec.Id)
	if err := row.SetSecret(app, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	row.SetEnabled(true)

	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}

	if on, err := core.HasActiveTOTP(app, rec); err != nil || !on {
		t.Fatalf("the TOTP must be active before the takeover: %v %v", on, err)
	}
}

func requireTOTPGone(t testing.TB, app core.App, rec *core.Record) {
	t.Helper()

	if on, err := core.HasActiveTOTP(app, rec); err != nil || on {
		t.Fatalf("a TOTP enrolled before the takeover survived: %v %v", on, err)
	}
}

func requireKeyDead(t testing.TB, app core.App, key string) {
	t.Helper()

	if _, _, err := core.AuthenticateAPIKey(app, key); err == nil {
		t.Fatal("an API key minted before the takeover still authenticates")
	}
}

// Takeover clean-up of an unverified, pre-registered account (audit lead U5 and
// its review): every secret the pre-registerer set is gone, API keys included.

func TestSSOTakeoverRevokesAPIKeys(t *testing.T) {
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})

	user := env.seedUser("squat@"+ssoDomain, false)
	key := mintAPIKey(t, env.app, user)
	seedTOTP(t, env.app, user)

	back := env.signIn(env.browser(), connID, idClaims("sub-sq", "squat@"+ssoDomain, true, nil))
	if back.Query().Get("sso_code") == "" {
		t.Fatalf("expected a code: %s", back)
	}

	requireKeyDead(t, env.app, key)
	requireTOTPGone(t, env.app, user)
}

func TestOAuth2TakeoverRevokesAPIKeys(t *testing.T) {
	t.Parallel()

	var key string

	scenario := tests.ApiScenario{
		Name:   "unverified account with an API key signs in by OAuth2",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-oauth2",
		Body:   strings.NewReader(`{"provider":"test","code":"123","redirectURL":"https://example.com"}`),
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			victim, err := app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil || victim.Verified() {
				t.Fatalf("expected an unverified fixture: %v", err)
			}

			key = mintAPIKey(t, app, victim)
			seedTOTP(t, app, victim)

			auth.Providers["test"] = func() auth.Provider {
				return &oauth2MockProvider{
					AuthUser: &auth.AuthUser{Id: "owner_id", Email: "test@example.com"},
					Token:    &oauth2.Token{AccessToken: "abc"},
				}
			}

			col := victim.Collection()
			col.MFA.Enabled = false
			col.OAuth2.Enabled = true
			col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test", ClientId: "123", ClientSecret: "456"}}

			if err := app.Save(col); err != nil {
				t.Fatal(err)
			}
		},
		ExpectedStatus:  200,
		ExpectedContent: []string{`"token":`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			requireKeyDead(t, app, key)

			victim, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			requireTOTPGone(t, app, victim)
		},
	}

	scenario.Test(t)
}

func TestOTPTakeoverRevokesAPIKeysAndPassKeys(t *testing.T) {
	t.Parallel()

	var key string

	scenario := tests.ApiScenario{
		Name:   "unverified account with an API key and a passkey signs in with its email OTP",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-otp",
		Body:   strings.NewReader(`{"otpId":"` + strings.Repeat("a", 15) + `","password":"123456"}`),
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			user, err := app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil {
				t.Fatal(err)
			}

			user.SetVerified(false)
			if err := app.Save(user); err != nil {
				t.Fatal(err)
			}

			user.Collection().MFA.Enabled = false
			if err := app.Save(user.Collection()); err != nil {
				t.Fatal(err)
			}

			key = mintAPIKey(t, app, user)
			seedPasskey(t, app, user, "squatter-cred")
			seedTOTP(t, app, user)

			otp := core.NewOTP(app)
			otp.Id = strings.Repeat("a", 15)
			otp.SetCollectionRef(user.Collection().Id)
			otp.SetRecordRef(user.Id)
			otp.SetPassword("123456")
			otp.SetSentTo(user.Email())

			if err := app.Save(otp); err != nil {
				t.Fatal(err)
			}
		},
		ExpectedStatus:  200,
		ExpectedContent: []string{`"token":`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			requireKeyDead(t, app, key)

			user, err := app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil {
				t.Fatal(err)
			}

			if got := passkeyCount(t, app, user); got != 0 {
				t.Fatalf("passkeys after the OTP takeover = %d, want 0", got)
			}

			requireTOTPGone(t, app, user)
		},
	}

	scenario.Test(t)
}

// With the collection's MFA on, the password is not reset, but the passkeys and
// the TOTP a squatter enrolled still go: they are the squatter's own factors.
func TestOTPTakeoverWithMFAOnDropsPasskeysAndTOTP(t *testing.T) {
	t.Parallel()

	var key string

	scenario := tests.ApiScenario{
		Name:   "unverified account with a passkey and a TOTP signs in with its email OTP, MFA on",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-otp",
		Body:   strings.NewReader(`{"otpId":"` + strings.Repeat("b", 15) + `","password":"123456"}`),
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			user, err := app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil {
				t.Fatal(err)
			}

			user.SetVerified(false)
			if err := app.Save(user); err != nil {
				t.Fatal(err)
			}

			user.Collection().MFA.Enabled = true
			if err := app.Save(user.Collection()); err != nil {
				t.Fatal(err)
			}

			key = mintAPIKey(t, app, user)
			seedPasskey(t, app, user, "squatter-cred-mfa")
			seedTOTP(t, app, user)

			otp := core.NewOTP(app)
			otp.Id = strings.Repeat("b", 15)
			otp.SetCollectionRef(user.Collection().Id)
			otp.SetRecordRef(user.Id)
			otp.SetPassword("123456")
			otp.SetSentTo(user.Email())

			if err := app.Save(otp); err != nil {
				t.Fatal(err)
			}
		},
		ExpectedStatus:  401, // MFA: a second factor is still asked for
		ExpectedContent: []string{`"mfaId"`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			requireKeyDead(t, app, key)

			user, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			if got := passkeyCount(t, app, user); got != 0 {
				t.Fatalf("passkeys after the OTP takeover (MFA on) = %d, want 0", got)
			}

			requireTOTPGone(t, app, user)
		},
	}

	scenario.Test(t)
}

// Confirming a password reset proves the address, so it flips verified like
// the other takeover paths do: whatever a pre-registerer attached goes too.
func TestPasswordResetConfirmTakeoverDropsEverythingThePreRegistererSet(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	user, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user.SetVerified(false)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	key := mintAPIKey(t, env.app, user)
	seedPasskey(t, env.app, user, "squatter-cred-reset")
	seedTOTP(t, env.app, user)

	link := core.NewExternalAuth(env.app)
	link.SetCollectionRef(user.Collection().Id)
	link.SetRecordRef(user.Id)
	link.SetProvider("microsoft")
	link.SetProviderId("squatter")
	if err := env.app.Save(link); err != nil {
		t.Fatal(err)
	}

	token, err := user.NewPasswordResetToken()
	if err != nil {
		t.Fatal(err)
	}

	status, body := env.do(http.MethodPost, "/api/collections/users/confirm-password-reset", map[string]any{
		"token": token, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
	}, "")
	if status != http.StatusNoContent {
		t.Fatalf("confirm: %d %v", status, body)
	}

	fresh, _ := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if !fresh.Verified() {
		t.Fatal("setup: the reset did not verify the account")
	}

	requireKeyDead(t, env.app, key)
	requireTOTPGone(t, env.app, fresh)

	if got := passkeyCount(t, env.app, fresh); got != 0 {
		t.Fatalf("passkeys after the reset = %d, want 0", got)
	}

	if linked, _ := env.app.FindAllExternalAuthsByRecord(fresh); len(linked) != 0 {
		t.Fatalf("%d OAuth2 links survived the reset", len(linked))
	}

	// the owner signs in normally with the new password
	status, body = env.do(http.MethodPost, "/api/collections/users/auth-with-password",
		map[string]any{"identity": "test@example.com", "password": "brandnewpass1"}, "")
	if status != http.StatusOK || body["token"] == nil {
		t.Fatalf("sign-in after the reset: %d %v", status, body)
	}
}

// A membership or a live recovery code the pre-registerer got for the account
// does not survive the owner proving the address (password reset path).
func TestPasswordResetConfirmTakeoverDropsMembershipsAndRecoveryCodes(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	user, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user.SetVerified(false)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	orgs, _ := env.app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	org := core.NewRecord(orgs)
	org.Set("name", "Squat Parish")
	org.Set("slug", "squat-parish")
	if err := env.app.Save(org); err != nil {
		t.Fatal(err)
	}

	members, _ := env.app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	member := core.NewRecord(members)
	member.Set("org", org.Id)
	member.Set("user", user.Id)
	member.Set("role", "member")
	member.Set("status", "active")
	if err := env.app.Save(member); err != nil {
		t.Fatal(err)
	}

	codes, _ := env.app.FindCollectionByNameOrId(core.CollectionNameRecoveryCodes)
	code := core.NewRecord(codes)
	code.Set("user", user.Id)
	code.Set("org", org.Id)
	code.Set("channel", core.RecoveryChannelDisplay)
	code.Set("verification", core.RecoveryVerificationOther)
	code.Set("expires", time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05.000Z"))
	code.Set("ref", "abcd1234")
	code.Set("codeHash", strings.Repeat("a", 64))
	if err := env.app.Save(code); err != nil {
		t.Fatal(err)
	}

	token, _ := user.NewPasswordResetToken()
	status, body := env.do(http.MethodPost, "/api/collections/users/confirm-password-reset", map[string]any{
		"token": token, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
	}, "")
	if status != http.StatusNoContent {
		t.Fatalf("confirm: %d %v", status, body)
	}

	for _, c := range []string{core.CollectionNameOrgMembers, core.CollectionNameRecoveryCodes} {
		rows, err := env.app.FindRecordsByFilter(c, "user = {:u}", "", 0, 0, map[string]any{"u": user.Id})
		if err != nil || len(rows) != 0 {
			t.Fatalf("%s rows of the pre-registerer after the takeover: %d (%v)", c, len(rows), err)
		}
	}
}

// When the takeover clean-up fails, the account is not left half taken over:
// the sign-in fails and the account stays unverified.
func TestOTPTakeoverCleanupFailureFailsTheSignIn(t *testing.T) {
	t.Parallel()

	scenario := tests.ApiScenario{
		Name:   "an API key that cannot be deleted fails the email OTP sign-in",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-otp",
		Body:   strings.NewReader(`{"otpId":"` + strings.Repeat("b", 15) + `","password":"123456"}`),
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			user, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			user.SetVerified(false)
			if err := app.Save(user); err != nil {
				t.Fatal(err)
			}

			user.Collection().MFA.Enabled = false
			if err := app.Save(user.Collection()); err != nil {
				t.Fatal(err)
			}

			mintAPIKey(t, app, user)
			tests.BlockWrites(t, app, "otp_block_keys", core.CollectionNameAPIKeys, "UPDATE", "")
			tests.BlockWrites(t, app, "otp_block_keys_del", core.CollectionNameAPIKeys, "DELETE", "")

			otp := core.NewOTP(app)
			otp.Id = strings.Repeat("b", 15)
			otp.SetCollectionRef(user.Collection().Id)
			otp.SetRecordRef(user.Id)
			otp.SetPassword("123456")
			otp.SetSentTo(user.Email())
			if err := app.Save(otp); err != nil {
				t.Fatal(err)
			}
		},
		ExpectedStatus:     500,
		ExpectedContent:    []string{`"message"`},
		NotExpectedContent: []string{`"token":`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			user, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			if user.Verified() {
				t.Fatal("the account was verified although the clean-up failed")
			}
		},
	}

	scenario.Test(t)
}
