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

func seedPasskey(t testing.TB, app core.App, rec *core.Record, credID string) {
	t.Helper()

	row := core.NewWebAuthnCredential(app)
	row.SetCollectionRef(rec.Collection().Id)
	row.SetRecordRef(rec.Id)
	row.SetCredentialId(credID)
	row.SetPublicKey("AAAA")

	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}
}

func passkeyCount(t testing.TB, app core.App, rec *core.Record) int {
	t.Helper()

	recs, err := app.FindAllRecords(core.CollectionNameWebAuthnCredentials)
	if err != nil {
		t.Fatal(err)
	}

	n := 0

	for _, r := range recs {
		if r.GetString("recordRef") == rec.Id {
			n++
		}
	}

	return n
}

// TestSSOTakeoverDropsThePassKeysOfAPreRegisteredAccount is the regression test
// for audit lead U5: a squatter who pre-registered the address and enrolled a
// passkey must not keep it once the real owner takes the account over by SSO.
func TestSSOTakeoverDropsThePassKeysOfAPreRegisteredAccount(t *testing.T) {
	scenarios := []struct {
		name      string
		verified  bool
		wantAfter int
	}{
		{"an unverified pre-registered account loses its passkeys", false, 0},
		{"an already verified account keeps its passkeys", true, 1},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			env := newSSOEnv(t)
			connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})

			users, err := env.app.FindCollectionByNameOrId("users")
			orgMust(t, err)

			users.WebAuthn.Enabled = true
			orgMust(t, env.app.Save(users))

			user := env.seedUser("squat@"+ssoDomain, s.verified)
			seedPasskey(t, env.app, user, "squatter-cred")

			back := env.signIn(env.browser(), connID, idClaims("sub-sq", "squat@"+ssoDomain, true, nil))
			if back.Query().Get("sso_code") == "" {
				t.Fatalf("expected a code: %s", back)
			}

			if got := passkeyCount(t, env.app, user); got != s.wantAfter {
				t.Fatalf("passkeys after the sign-in = %d, want %d", got, s.wantAfter)
			}
		})
	}
}

// TestOAuth2PreHijackDropsThePassKeysOfAnUnverifiedAccount is the same lead
// for the OAuth2 sign-in defence, which already resets the password and the
// other provider links of an unverified account.
func TestOAuth2PreHijackDropsThePassKeysOfAnUnverifiedAccount(t *testing.T) {
	t.Parallel()

	var victim *core.Record

	scenario := tests.ApiScenario{
		Name:   "unverified account with a passkey signs in by OAuth2",
		Method: http.MethodPost,
		URL:    "/api/collections/users/auth-with-oauth2",
		Body:   strings.NewReader(`{"provider":"test","code":"123","redirectURL":"https://example.com"}`),
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			var err error

			victim, err = app.FindAuthRecordByEmail("users", "test@example.com")
			if err != nil {
				t.Fatal(err)
			}

			if victim.Verified() {
				t.Fatal("expected an unverified fixture")
			}

			seedPasskey(t, app, victim, "squatter-cred")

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
			if got := passkeyCount(t, app, victim); got != 0 {
				t.Fatalf("passkeys after the OAuth2 takeover = %d, want 0", got)
			}
		},
	}

	scenario.Test(t)
}
