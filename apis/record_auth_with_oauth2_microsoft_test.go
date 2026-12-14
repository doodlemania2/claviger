package apis_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/golang-jwt/jwt/v5"
)

// microsoftStub answers the token and Graph /me calls of the built-in
// Microsoft provider, as a foreign (attacker-run) Entra tenant would: the user
// id is a foreign object id and "mail" is the victim's address. Like Entra it
// returns an id_token only when the sign-in asked for the openid scope
// (idTokenAllowed, set by the test from the provider's real scopes).
func microsoftStub(t testing.TB, mail string, idTokenClaims jwt.MapClaims, idTokenAllowed *atomic.Bool) *httptest.Server {
	t.Helper()

	idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, idTokenClaims).SignedString([]byte("stub"))
	if err != nil {
		t.Fatal(err)
	}

	// any tenant path: ".../token" is the token endpoint, ".../me" is Graph
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if strings.HasSuffix(r.URL.Path, "/token") {
			body := `{"access_token":"abc","token_type":"Bearer","expires_in":3600`
			if idTokenAllowed.Load() {
				body += `,"id_token":"` + idToken + `"`
			}

			_, _ = w.Write([]byte(body + `}`))

			return
		}

		_, _ = w.Write([]byte(`{"id":"foreign-oid","displayName":"Mallory","mail":"` + mail + `"}`))
	}))
	t.Cleanup(srv.Close)

	return srv
}

// TestRecordAuthWithOAuth2MicrosoftEmailSource covers audit lead U4: which
// Microsoft email source may link a sign-in to an existing account.
//
// With no explicit idTokenEmailClaim a multi-tenant auth URL trusts only a
// verified-domain email (never the Graph "mail" attribute), while a pinned
// tenant keeps "mail"; an explicit claim setting always wins (TDP-1047 U4).
func TestRecordAuthWithOAuth2MicrosoftEmailSource(t *testing.T) {
	t.Parallel()

	const victimEmail = "test2@example.com"

	now := time.Now().Unix()
	baseClaims := func(extra jwt.MapClaims) jwt.MapClaims {
		c := jwt.MapClaims{"iat": now - 5, "exp": now + 300}
		for k, v := range extra {
			c[k] = v
		}

		return c
	}

	rows := []struct {
		name       string
		extra      map[string]any
		authPath   string
		tokenPath  string
		claims     jwt.MapClaims
		wantLinked bool
	}{
		{"default on a multi-tenant URL ignores the Graph mail attribute", nil, "/common/oauth2/authorize", "/token", baseClaims(nil), false},
		{"default on the organizations URL ignores the Graph mail attribute", nil, "/organizations/oauth2/authorize", "/token", baseClaims(nil), false},
		{"default on a multi-tenant URL trusts a verified-domain email", nil, "/common/oauth2/authorize", "/token", baseClaims(jwt.MapClaims{"email": victimEmail, "xms_edov": true}), true},
		{"default on a pinned tenant still uses the Graph mail attribute", nil, "/0a1b2c3d-0000-0000-0000-000000000000/oauth2/authorize", "/0a1b2c3d-0000-0000-0000-000000000000/oauth2/token", baseClaims(nil), true},
		{"pinned auth URL with the token URL left on common ignores the Graph mail attribute", nil, "/0a1b2c3d-0000-0000-0000-000000000000/oauth2/authorize", "/common/oauth2/token", baseClaims(nil), false},
		{"explicit email claim is still honoured", map[string]any{"idTokenEmailClaim": "email"}, "/common/oauth2/authorize", "/token", baseClaims(jwt.MapClaims{"email": victimEmail}), true},
		{"email_and_xms_edov without xms_edov", map[string]any{"idTokenEmailClaim": "email_and_xms_edov"}, "/common/oauth2/authorize", "/token", baseClaims(jwt.MapClaims{"email": victimEmail}), false},
		{"verified_primary_email without the claim", map[string]any{"idTokenEmailClaim": "verified_primary_email"}, "/common/oauth2/authorize", "/token", baseClaims(jwt.MapClaims{"email": victimEmail}), false},
		{"email_and_xms_edov with xms_edov", map[string]any{"idTokenEmailClaim": "email_and_xms_edov"}, "/common/oauth2/authorize", "/token", baseClaims(jwt.MapClaims{"email": victimEmail, "xms_edov": true}), true},
	}

	scenarios := make([]tests.ApiScenario, 0, len(rows))

	for _, r := range rows {
		var victimId string

		scenarios = append(scenarios, tests.ApiScenario{
			Name:   r.name,
			Method: http.MethodPost,
			URL:    "/api/collections/users/auth-with-oauth2",
			Body:   strings.NewReader(`{"provider":"microsoft","code":"123","redirectURL":"https://example.com"}`),
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
				var openid atomic.Bool

				srv := microsoftStub(t, victimEmail, r.claims, &openid)

				victim, err := app.FindAuthRecordByEmail("users", victimEmail)
				if err != nil {
					t.Fatal(err)
				}

				victimId = victim.Id

				col := victim.Collection()
				col.MFA.Enabled = false
				col.OAuth2.Enabled = true
				col.OAuth2.Providers = []core.OAuth2ProviderConfig{{
					Name:         "microsoft",
					ClientId:     "123",
					ClientSecret: "456",
					AuthURL:      srv.URL + r.authPath,
					TokenURL:     srv.URL + r.tokenPath,
					UserInfoURL:  srv.URL + "/me",
					Extra:        r.extra,
				}}

				if err := app.Save(col); err != nil {
					t.Fatal(err)
				}

				// the scopes the sign-in would really request
				prov, err := col.OAuth2.Providers[0].InitProvider()
				if err != nil {
					t.Fatal(err)
				}

				openid.Store(slices.Contains(prov.Scopes(), "openid"))
			},
			ExpectedStatus: 200,
			ExpectedContent: []string{
				`"token":`,
			},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
				ea, err := app.FindFirstExternalAuthByExpr(dbx.HashExp{"provider": "microsoft", "providerId": "foreign-oid"})

				linkedToVictim := err == nil && ea.RecordRef() == victimId
				if linkedToVictim != r.wantLinked {
					t.Fatalf("linked to the existing account = %v, want %v", linkedToVictim, r.wantLinked)
				}
			},
		})
	}

	for _, s := range scenarios {
		s.Test(t)
	}
}
