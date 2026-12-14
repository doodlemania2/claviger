package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/types"
	"golang.org/x/oauth2"
)

// Error branches of the account takeover (TDP-1047): when the clean-up or the
// save of a takeover cannot be stored, the request fails and the account keeps
// what it had, instead of a half taken over account that still signs in.

func unverifiedCeremonyUser(t testing.TB, env *ceremonyEnv) *core.Record {
	t.Helper()

	user, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user.SetVerified(false)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	return user
}

func TestPasswordResetConfirmTakeoverFailuresFailTheReset(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(t *testing.T, env *ceremonyEnv, user *core.Record)
	}{
		{"the save of the account", func(t *testing.T, env *ceremonyEnv, _ *core.Record) {
			tests.BlockWrites(t, env.app, "cov_pr_save", "users", "UPDATE", "")
		}},
		{"the delete of a linked OAuth2 identity", func(t *testing.T, env *ceremonyEnv, user *core.Record) {
			link := core.NewExternalAuth(env.app)
			link.SetCollectionRef(user.Collection().Id)
			link.SetRecordRef(user.Id)
			link.SetProvider("microsoft")
			link.SetProviderId("squatter-pr")
			if err := env.app.Save(link); err != nil {
				t.Fatal(err)
			}
			tests.BlockWrites(t, env.app, "cov_pr_links", core.CollectionNameExternalAuths, "DELETE", "")
		}},
		{"the delete of an API key", func(t *testing.T, env *ceremonyEnv, user *core.Record) {
			mintAPIKey(t, env.app, user)
			tests.BlockWrites(t, env.app, "cov_pr_keys", core.CollectionNameAPIKeys, "DELETE", "")
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			env := newCeremonyEnv(t)
			user := unverifiedCeremonyUser(t, env)
			token, err := user.NewPasswordResetToken()
			if err != nil {
				t.Fatal(err)
			}

			c.setup(t, env, user)

			status, body := env.do(http.MethodPost, "/api/collections/users/confirm-password-reset", map[string]any{
				"token": token, "password": "brandnewpass1", "passwordConfirm": "brandnewpass1",
			}, "")
			if status != http.StatusBadRequest {
				t.Fatalf("a reset whose takeover fails (%s): %d %v, want 400", c.name, status, body)
			}

			fresh, _ := env.app.FindAuthRecordByEmail("users", "test@example.com")
			if fresh.Verified() || fresh.ValidatePassword("brandnewpass1") {
				t.Fatalf("the failed reset left a partial change (%s)", c.name)
			}
		})
	}
}

func TestEmailOTPSaveFailureFailsTheSignIn(t *testing.T) {
	t.Parallel()

	scenario := tests.ApiScenario{
		Name:   "the account save of an email OTP sign-in cannot be stored",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-otp",
		Body:   strings.NewReader(`{"otpId":"` + strings.Repeat("c", 15) + `","password":"123456"}`),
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

			otp := core.NewOTP(app)
			otp.Id = strings.Repeat("c", 15)
			otp.SetCollectionRef(user.Collection().Id)
			otp.SetRecordRef(user.Id)
			otp.SetPassword("123456")
			otp.SetSentTo(user.Email())
			if err := app.Save(otp); err != nil {
				t.Fatal(err)
			}

			tests.BlockWrites(t, app, "otp_block_user_save", "users", "UPDATE", "")
		},
		ExpectedStatus:     500,
		ExpectedContent:    []string{`"message"`},
		NotExpectedContent: []string{`"token":`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			user, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			if user.Verified() {
				t.Fatal("the account was verified although its save failed")
			}
		},
	}

	scenario.Test(t)
}

func oauth2TakeoverScenario(name string, block func(t testing.TB, app *tests.TestApp, user *core.Record), headers map[string]string, status int) tests.ApiScenario {
	return tests.ApiScenario{
		Name:    name,
		Method:  http.MethodPost,
		URL:     "/api/collections/users/auth-with-oauth2",
		Body:    strings.NewReader(`{"provider":"test","code":"123","redirectURL":"https://example.com"}`),
		Headers: headers,
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			victim, err := app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil || victim.Verified() {
				t.Fatalf("expected an unverified fixture: %v", err)
			}

			auth.Providers["test"] = func() auth.Provider {
				return &oauth2MockProvider{
					AuthUser: &auth.AuthUser{Id: "owner_id_cov", Email: "test@example.com"},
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

			block(t, app, victim)
		},
		ExpectedStatus:     status,
		ExpectedContent:    []string{`"message"`},
		NotExpectedContent: []string{`"token":`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
			victim, _ := app.FindAuthRecordByEmail("users", "test@example.com")
			if victim.Verified() {
				t.Fatal("the account was verified although the takeover failed")
			}
		},
	}
}

func TestOAuth2TakeoverCleanupFailureFailsTheSignIn(t *testing.T) {
	t.Parallel()

	scenario := oauth2TakeoverScenario("an API key that cannot be deleted fails the OAuth2 takeover",
		func(t testing.TB, app *tests.TestApp, user *core.Record) {
			mintAPIKey(t, app, user)
			tests.BlockWrites(t, app, "o2_block_keys_del", core.CollectionNameAPIKeys, "DELETE", "")
		}, nil, http.StatusBadRequest)
	scenario.Test(t)
}

// A link made while signed in takes the row lock of the account first; when
// that cannot be done the link is refused and nothing is stored.
func TestOAuth2LinkWhileSignedInFailsWhenTheOwnerRowCannotBeLocked(t *testing.T) {
	t.Parallel()

	scenario := oauth2TakeoverScenario("the owner row of a signed-in link cannot be locked",
		func(t testing.TB, app *tests.TestApp, _ *core.Record) {
			tests.BlockWrites(t, app, "o2_block_owner_lock", "users", "UPDATE", "")
		}, map[string]string{"Authorization": ceremonyUserToken}, http.StatusBadRequest)
	scenario.Test(t)
}

// A passkey registration saved for its owner fails with a 500 when the row
// cannot be stored.
func TestWebAuthnRegisterFinishSaveFailure(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	authn := newSoftAuthenticator(t, ceremonyRPID)

	status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-begin",
		map[string]any{"password": totpPassword}, ceremonyUserToken)
	if status != http.StatusOK {
		t.Fatalf("register-begin: %d %v", status, body)
	}

	payload := authn.attestation(t, challengeFrom(t, body), ceremonyAppURL)
	payload["sessionToken"] = sessionTokenFrom(t, body)

	release := tests.BlockWrites(t, env.app, "cov_block_passkey", core.CollectionNameWebAuthnCredentials, "INSERT", "")
	status, body = env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-finish", payload, ceremonyUserToken)
	release()

	if status != http.StatusInternalServerError {
		t.Fatalf("register-finish with an unwritable table: %d %v, want 500", status, body)
	}

	if n := passkeyCount(t, env.app, covCeremonyUser(t, env)); n != 0 {
		t.Fatalf("%d passkey(s) stored by the failed registration", n)
	}
}

func covCeremonyUser(t testing.TB, env *ceremonyEnv) *core.Record {
	t.Helper()

	user, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	return user
}

// --- text message sign-in: the refusals and failures of the code and the proof

func (env *smsEnv) startCode(phone string) (otpId, code string) {
	env.t.Helper()

	_, body := env.request(phone)
	otpId, _ = body["otpId"].(string)
	_, code = env.waitText(1)

	return otpId, code
}

func TestSMSOTPCodeRowStoreFailureIs500(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550201")

	// the collection of the code rows is gone from the schema
	if _, err := env.app.DB().NewQuery("DELETE FROM {{_collections}} WHERE [[name]] = {:n}").
		Bind(map[string]any{"n": core.CollectionNameSMSOTPs}).Execute(); err != nil {
		t.Fatal(err)
	}
	if err := env.app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	status, body := env.request("+12125550201")
	if status != http.StatusInternalServerError {
		t.Fatalf("request without the code collection: %d %v, want 500", status, body)
	}
}

func TestSMSOTPCodeOfAnotherCollectionIsRefused(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidder("+12125550202")

	otpCol, _ := env.app.FindCachedCollectionByNameOrId(core.CollectionNameSMSOTPs)
	users, _ := env.app.FindCachedCollectionByNameOrId("users")
	row := core.NewRecord(otpCol)
	row.Set("collectionRef", users.Id)
	row.Set("recordRef", r.Id)
	row.Set("phone", "+12125550202")
	row.Set("codeHash", "x")
	row.Set("attempts", 0)
	row.Set("expires", types.NowDateTime().Add(time.Hour))
	if err := env.app.Save(row); err != nil {
		t.Fatal(err)
	}

	if status, body := env.verify(row.Id, "123456"); status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("a code of another collection: %d %v", status, body)
	}
}

func TestSMSOTPExpiredCodeIsRefusedAndDeleted(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550203")
	otpId, code := env.startCode("+12125550203")

	row, _ := env.app.FindRecordById(core.CollectionNameSMSOTPs, otpId)
	row.Set("expires", types.NowDateTime().Add(-time.Minute))
	if err := env.app.Save(row); err != nil {
		t.Fatal(err)
	}

	if status, body := env.verify(otpId, code); status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("an expired code: %d %v", status, body)
	}

	if _, err := env.app.FindRecordById(core.CollectionNameSMSOTPs, otpId); err == nil {
		t.Fatal("the expired code row was kept")
	}
}

func TestSMSOTPCodeWithNoAttemptLeftIsRefusedAndDeleted(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550204")
	otpId, code := env.startCode("+12125550204")

	row, _ := env.app.FindRecordById(core.CollectionNameSMSOTPs, otpId)
	row.Set("attempts", 99)
	if err := env.app.Save(row); err != nil {
		t.Fatal(err)
	}

	// even the right code is refused once the attempts are used up
	if status, body := env.verify(otpId, code); status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("a spent code: %d %v", status, body)
	}

	if _, err := env.app.FindRecordById(core.CollectionNameSMSOTPs, otpId); err == nil {
		t.Fatal("the spent code row was kept")
	}
}

// A collection stored before the verified field became required signs in
// without the takeover protection (and says so at boot).
func TestSMSOTPWithoutVerifiedFieldSignsInWithoutAProofRow(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidder("+12125550205")

	env.col.SMSOTP.VerifiedField = ""
	if err := env.app.SaveNoValidate(env.col); err != nil {
		t.Fatal(err)
	}

	otpId, code := env.startCode("+12125550205")
	if status, body := env.verify(otpId, code); status != http.StatusOK || body["token"] == nil {
		t.Fatalf("sign-in without a verified field: %d %v", status, body)
	}

	if has, _ := core.HasSMSNumberProof(env.app, r); has {
		t.Fatal("a proof row was written for a collection without a verified field")
	}
}

func TestSMSOTPUnreadableProofTableFailsTheSignIn(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidderWithEmail("+12125550206", "attacker@example.test")
	otpId, code := env.startCode("+12125550206")

	if _, err := env.app.DB().NewQuery("ALTER TABLE {{" + core.CollectionNameSMSOTPProofs + "}} RENAME TO {{_smsOtpProofsMoved}}").Execute(); err != nil {
		t.Fatal(err)
	}

	if status, body := env.verify(otpId, code); status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("sign-in with an unreadable proof table: %d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "attacker@example.test" || fresh.GetBool("phoneVerified") {
		t.Fatal("a failed sign-in changed the account")
	}
}

// An account an operator verified has no proof row yet; failing to note it must
// not fail the sign-in (the row is written again at the next one).
func TestSMSOTPOperatorVerifiedAccountSignsInWhenTheProofCannotBeNoted(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidder("+12125550207")
	r.Set("phoneVerified", true)
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}

	otpId, code := env.startCode("+12125550207")

	tests.BlockWrites(t, env.app, "cov_block_noting", core.CollectionNameSMSOTPProofs, "INSERT", "")

	if status, body := env.verify(otpId, code); status != http.StatusOK || body["token"] == nil {
		t.Fatalf("sign-in: %d %v", status, body)
	}

	if has, _ := core.HasSMSNumberProof(env.app, r); has {
		t.Fatal("setup: the proof row was written although inserts are blocked")
	}
}
