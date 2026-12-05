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

// fork-local: data.oauth2.code "oauth2_no_account", and linking with a token

// the identity the "test_noacct" provider returns; set by each scenario (the
// test is not parallel). Registered once, so the parallel upstream OAuth2
// tests, which rewrite auth.Providers["test"], are never touched.
var noAccountUser = &auth.AuthUser{Id: "relay_1", Email: "x7k2@privaterelay.example.com"}

func init() {
	auth.Providers["test_noacct"] = func() auth.Provider {
		return &oauth2MockProvider{AuthUser: noAccountUser, Token: &oauth2.Token{AccessToken: "abc"}}
	}
}

func TestOAuth2NoAccountIsMarkedAndATokenLinks(t *testing.T) {
	setup := func(createRule *string) func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
		return func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
			col, err := app.FindCollectionByNameOrId("users")
			if err != nil {
				t.Fatal(err)
			}
			col.CreateRule = createRule
			col.MFA.Enabled = false
			col.OAuth2.Enabled = true
			col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_noacct", ClientId: "123", ClientSecret: "456"}}
			if err := app.Save(col); err != nil {
				t.Fatal(err)
			}
		}
	}

	body := `{"provider":"test_noacct","code":"123","redirectURL":"https://example.com"}`
	failingRule := `@request.auth.id != ""`

	linkCount := func(app *tests.TestApp, recordId string) int {
		r, err := app.FindRecordById("users", recordId)
		if err != nil {
			return -1
		}
		links, _ := app.FindAllExternalAuthsByRecord(r)
		c := 0
		for _, l := range links {
			if l.Provider() == "test_noacct" && l.ProviderId() == noAccountUser.Id {
				c++
			}
		}
		return c
	}

	scenarios := []tests.ApiScenario{
		{
			Name:            "no account, create rule null: 403 marked",
			Method:          http.MethodPost,
			URL:             "/api/collections/users/auth-with-oauth2",
			Body:            strings.NewReader(body),
			BeforeTestFunc:  setup(nil),
			ExpectedStatus:  403,
			ExpectedContent: []string{`"message":"Only superusers can perform this action."`, `"oauth2":{"code":"oauth2_no_account"`},
			ExpectedEvents:  map[string]int{"*": 0, "OnRecordAuthWithOAuth2Request": 1},
		},
		{
			Name:            "no account, create rule fails: 400 marked",
			Method:          http.MethodPost,
			URL:             "/api/collections/users/auth-with-oauth2",
			Body:            strings.NewReader(body),
			BeforeTestFunc:  setup(&failingRule),
			ExpectedStatus:  400,
			ExpectedContent: []string{`"oauth2":{"code":"oauth2_no_account"`},
			ExpectedEvents:  map[string]int{"*": 0, "OnRecordAuthWithOAuth2Request": 1},
		},
		{
			Name:   "no account, but signed in: the identity is linked to the signed-in account",
			Method: http.MethodPost,
			URL:    "/api/collections/users/auth-with-oauth2",
			Body:   strings.NewReader(body),
			Headers: map[string]string{
				// users record 4q1xlclmfloku33 (test@example.com)
				"Authorization": "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6IjRxMXhsY2xtZmxva3UzMyIsInR5cGUiOiJhdXRoIiwiY29sbGVjdGlvbklkIjoiX3BiX3VzZXJzX2F1dGhfIiwiZXhwIjoyNTI0NjA0NDYxLCJyZWZyZXNoYWJsZSI6dHJ1ZX0.ZT3F0Z3iM-xbGgSG3LEKiEzHrPHr8t8IuHLZGGNuxLo",
			},
			BeforeTestFunc:     setup(nil),
			ExpectedStatus:     200,
			ExpectedContent:    []string{`"email":"test@example.com"`, `"token":`},
			NotExpectedContent: []string{`oauth2_no_account`},
			ExpectedEvents:     map[string]int{"OnRecordAuthWithOAuth2Request": 1},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				if linkCount(app, "4q1xlclmfloku33") != 1 {
					t.Fatal("the identity was not linked to the signed-in account")
				}
			},
		},
		{
			Name:   "signed in, collection MFA on: 401 with an mfaId, and the link is already saved",
			Method: http.MethodPost,
			URL:    "/api/collections/users/auth-with-oauth2",
			Body:   strings.NewReader(body),
			Headers: map[string]string{
				"Authorization": "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6IjRxMXhsY2xtZmxva3UzMyIsInR5cGUiOiJhdXRoIiwiY29sbGVjdGlvbklkIjoiX3BiX3VzZXJzX2F1dGhfIiwiZXhwIjoyNTI0NjA0NDYxLCJyZWZyZXNoYWJsZSI6dHJ1ZX0.ZT3F0Z3iM-xbGgSG3LEKiEzHrPHr8t8IuHLZGGNuxLo",
			},
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
				setup(nil)(t, app, e)
				col, _ := app.FindCollectionByNameOrId("users")
				col.MFA.Enabled = true
				col.OTP.Enabled = true
				if err := app.Save(col); err != nil {
					t.Fatal(err)
				}
			},
			ExpectedStatus:  401,
			ExpectedContent: []string{`"mfaId":`},
			ExpectedEvents:  map[string]int{"OnRecordAuthWithOAuth2Request": 1},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				if linkCount(app, "4q1xlclmfloku33") != 1 {
					t.Fatal("the identity was not linked before the MFA step")
				}
			},
		},
	}

	for _, s := range scenarios {
		s.Test(t)
	}
}
