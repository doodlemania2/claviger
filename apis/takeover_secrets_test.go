package apis_test

import (
	"net/http"
	"strings"
	"testing"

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

	back := env.signIn(env.browser(), connID, idClaims("sub-sq", "squat@"+ssoDomain, true, nil))
	if back.Query().Get("sso_code") == "" {
		t.Fatalf("expected a code: %s", back)
	}

	requireKeyDead(t, env.app, key)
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
		},
	}

	scenario.Test(t)
}
