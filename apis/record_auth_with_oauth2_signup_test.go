package apis_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/types"
	"golang.org/x/oauth2"
)

func TestOAuth2SignUpFields(t *testing.T) {
	const provider, password = "signup_fields_mock", "chosen-pass-1"

	scenarios := []struct {
		name          string
		providerEmail string
		data          map[string]any
		email         string
		verified      bool
		keepsPassword bool
	}{
		{"address of the provider", "new@example.com", map[string]any{"email": "new@example.com", "password": password, "passwordConfirm": password}, "new@example.com", true, true},
		{"no address sent", "new@example.com", map[string]any{"password": password, "passwordConfirm": password}, "new@example.com", true, true},
		{"another address", "new@example.com", map[string]any{"email": "other@example.com", "password": password, "passwordConfirm": password}, "other@example.com", false, false},
		{"provider without an address", "", map[string]any{"email": "other@example.com", "password": password, "passwordConfirm": password}, "other@example.com", false, false},
		{"another address, no password", "new@example.com", map[string]any{"email": "other@example.com"}, "other@example.com", false, false},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			app, err := tests.NewTestApp()
			if err != nil {
				t.Fatal(err)
			}
			defer app.Cleanup()

			auth.Providers[provider] = func() auth.Provider {
				return &oauth2MockProvider{AuthUser: &auth.AuthUser{Id: "p1", Email: s.providerEmail}, Token: &oauth2.Token{AccessToken: "abc"}}
			}
			defer delete(auth.Providers, provider)

			col, err := app.FindCollectionByNameOrId("users")
			if err != nil {
				t.Fatal(err)
			}
			col.MFA.Enabled = false
			col.CreateRule = types.Pointer(`@request.context = "oauth2"`)
			col.AuthRule = types.Pointer("verified = true")
			col.OAuth2.Enabled = true
			col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: provider, ClientId: "1", ClientSecret: "2"}}
			if err := app.Save(col); err != nil {
				t.Fatal(err)
			}

			router, err := apis.NewRouter(app)
			if err != nil {
				t.Fatal(err)
			}
			mux, err := router.BuildMux()
			if err != nil {
				t.Fatal(err)
			}

			body, _ := json.Marshal(map[string]any{
				"provider": provider, "code": "x", "codeVerifier": "x", "redirectURL": "https://example.com", "createData": s.data,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/collections/users/auth-with-oauth2", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)

			want := http.StatusOK
			if !s.verified {
				want = http.StatusForbidden // the auth rule
			}
			if res.Code != want {
				t.Fatalf("expected status %d, got %d: %s", want, res.Code, res.Body.String())
			}

			user, err := app.FindAuthRecordByEmail("users", s.email)
			if err != nil {
				t.Fatal(err)
			}
			if user.Verified() != s.verified {
				t.Errorf("expected verified %v, got %v", s.verified, user.Verified())
			}
			if got := user.ValidatePassword(password); got != s.keepsPassword {
				t.Errorf("expected the submitted password kept: %v, got %v", s.keepsPassword, got)
			}
		})
	}
}
