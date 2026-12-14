package auth

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestMicrosoftMultiTenantDetection(t *testing.T) {
	t.Parallel()

	const tenant = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/"

	cases := []struct {
		name            string
		authURL, tokURL string
		want            bool
	}{
		{"the defaults (common)", "", "", true}, // set below to the provider defaults
		{"auth url unset", "", tenant + "token", true},
		{"token url unset", tenant + "authorize", "", true},
		{"common", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", tenant + "token", true},
		{"organizations", tenant + "authorize", "https://login.microsoftonline.com/Organizations/oauth2/v2.0/token", true},
		{"consumers", "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize", tenant + "token", true},
		{"both pinned", tenant + "authorize", tenant + "token", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewMicrosoftProvider()
			p.SetAuthURL(c.authURL)
			p.SetTokenURL(c.tokURL)

			if got := p.multiTenant(); got != c.want {
				t.Fatalf("multiTenant() = %v, want %v", got, c.want)
			}
		})
	}

	// the shipped defaults are multi-tenant
	if !NewMicrosoftProvider().multiTenant() {
		t.Fatal("the default Microsoft provider must count as multi-tenant")
	}
}

func TestMicrosoftSetExtraAddsOpenIDOnlyWhereTheIdTokenIsTheEmailSource(t *testing.T) {
	t.Parallel()

	const tenant = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/"

	pinned := func() *Microsoft {
		p := NewMicrosoftProvider()
		p.SetAuthURL(tenant + "authorize")
		p.SetTokenURL(tenant + "token")

		return p
	}

	t.Run("multi-tenant default", func(t *testing.T) {
		p := NewMicrosoftProvider()
		p.SetExtra(nil)

		if !slices.Contains(p.Scopes(), "openid") {
			t.Fatalf("scopes %v lack openid", p.Scopes())
		}
	})

	t.Run("an explicit claim on a pinned tenant", func(t *testing.T) {
		p := pinned()
		p.SetExtra(map[string]any{extraIdTokenEmailClaim: "email"})

		if !slices.Contains(p.Scopes(), "openid") {
			t.Fatalf("scopes %v lack openid", p.Scopes())
		}
	})

	t.Run("a pinned tenant with no claim keeps the default scopes", func(t *testing.T) {
		p := pinned()
		p.SetExtra(nil)

		if slices.Contains(p.Scopes(), "openid") {
			t.Fatalf("scopes %v carry openid", p.Scopes())
		}
	})

	t.Run("openid is not added twice", func(t *testing.T) {
		p := NewMicrosoftProvider()
		p.SetScopes([]string{"User.Read", "openid"})
		p.SetExtra(nil)

		n := 0
		for _, s := range p.Scopes() {
			if s == "openid" {
				n++
			}
		}

		if n != 1 {
			t.Fatalf("scopes %v: openid %d times", p.Scopes(), n)
		}
	})
}

func TestMicrosoftFetchAuthUserEmailSource(t *testing.T) {
	t.Parallel()

	const (
		tenant    = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/"
		graphMail = "graph@example.test"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"oid-1","displayName":"Test","mail":"` + graphMail + `"}`))
	}))
	t.Cleanup(srv.Close)

	now := time.Now().Unix()
	tokenWith := func(claims jwt.MapClaims) *oauth2.Token {
		claims["iat"] = now - 5
		claims["exp"] = now + 300

		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("stub"))
		if err != nil {
			t.Fatal(err)
		}

		return (&oauth2.Token{AccessToken: "abc"}).WithExtra(map[string]any{"id_token": raw})
	}

	rows := []struct {
		name   string
		pinned bool
		claim  string
		claims jwt.MapClaims
		want   string
	}{
		{"multi-tenant default trusts a verified domain email", false, "",
			jwt.MapClaims{"email": "edov@example.test", "xms_edov": true}, "edov@example.test"},
		{"multi-tenant default ignores the Graph mail and an unverified email", false, "",
			jwt.MapClaims{"email": "edov@example.test", "xms_edov": false}, ""},
		{"pinned tenant default keeps the Graph mail", true, "",
			jwt.MapClaims{"email": "edov@example.test"}, graphMail},
		{"any_verified prefers the verified primary email", false, "any_verified",
			jwt.MapClaims{"verified_primary_email": "primary@example.test", "email": "e@example.test", "xms_edov": true}, "primary@example.test"},
		{"any_verified falls back to the verified domain email", false, "any_verified",
			jwt.MapClaims{"email": "edov@example.test", "xms_edov": true}, "edov@example.test"},
		{"verified_primary_email", true, "verified_primary_email",
			jwt.MapClaims{"verified_primary_email": "primary@example.test", "email": "e@example.test"}, "primary@example.test"},
		{"email_and_xms_edov needs xms_edov", true, "email_and_xms_edov",
			jwt.MapClaims{"email": "e@example.test"}, ""},
		{"email trusts the claim as is", true, "email",
			jwt.MapClaims{"email": "e@example.test"}, "e@example.test"},
	}

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			p := NewMicrosoftProvider()
			p.SetUserInfoURL(srv.URL)

			if r.pinned {
				p.SetAuthURL(tenant + "authorize")
				p.SetTokenURL(tenant + "token")
			}

			extra := map[string]any{}
			if r.claim != "" {
				extra[extraIdTokenEmailClaim] = r.claim
			}
			p.SetExtra(extra)

			user, err := p.FetchAuthUser(tokenWith(r.claims))
			if err != nil {
				t.Fatal(err)
			}

			if user.Email != r.want || user.Id != "oid-1" {
				t.Fatalf("email %q id %q, want %q", user.Email, user.Id, r.want)
			}
		})
	}
}
