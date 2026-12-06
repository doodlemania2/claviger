package apis_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/logger"
)

// fork-local: the WARN written when auth-with-oauth2 refuses with
// oauth2_no_account carries the email domain only.
func TestOAuth2NoAccountLogsDomainOnly(t *testing.T) {
	origUser := *noAccountUser
	defer func() { *noAccountUser = origUser }()

	body := `{"provider":"test_noacct","code":"123","redirectURL":"https://example.com"}`

	// the refusal log written for the request, after flushing the batch queue
	refusalLog := func(t testing.TB, app *tests.TestApp) (string, map[string]any) {
		h, ok := app.Logger().Handler().(*logger.BatchHandler)
		if !ok {
			t.Fatalf("unexpected logger handler %T", app.Logger().Handler())
		}
		if err := h.WriteAll(context.WithValue(context.Background(), logger.BlockKey, true)); err != nil {
			t.Fatal(err)
		}

		var found []core.Log
		if err := app.LogQuery().AndWhere(dbx.HashExp{"level": int(slog.LevelWarn)}).All(&found); err != nil {
			t.Fatal(err)
		}

		var matches []core.Log
		for _, l := range found {
			if strings.Contains(l.Message, "OAuth2 sign-in refused") {
				matches = append(matches, l)
			}
		}
		if len(matches) != 1 {
			t.Fatalf("expected exactly 1 refusal log, got %d", len(matches))
		}

		raw, _ := json.Marshal(matches[0])
		return string(raw), matches[0].Data
	}

	scenario := func(name string, user auth.AuthUser, expectDomain string, expectRelay bool, forbidden ...string) tests.ApiScenario {
		return tests.ApiScenario{
			Name:   name,
			Method: http.MethodPost,
			URL:    "/api/collections/users/auth-with-oauth2",
			Body:   strings.NewReader(body),
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
				*noAccountUser = user
				app.Settings().Logs.MaxDays = 5 // the test app keeps no logs by default
				app.Settings().Logs.MinLevel = int(slog.LevelInfo)
				col, err := app.FindCollectionByNameOrId("users")
				if err != nil {
					t.Fatal(err)
				}
				col.CreateRule = nil
				col.MFA.Enabled = false
				col.OAuth2.Enabled = true
				col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "test_noacct", ClientId: "123", ClientSecret: "456"}}
				if err := app.Save(col); err != nil {
					t.Fatal(err)
				}
			},
			ExpectedStatus:  403,
			ExpectedContent: []string{`"oauth2_no_account"`},
			ExpectedEvents:  map[string]int{"*": 0, "OnRecordAuthWithOAuth2Request": 1},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				raw, data := refusalLog(t, app)

				want := map[string]any{
					"collection":  "users",
					"provider":    "test_noacct",
					"emailDomain": expectDomain,
					"relay":       expectRelay,
					"reason":      "no_account",
				}
				for k, v := range want {
					if data[k] != v {
						t.Fatalf("log attribute %q: expected %v, got %v (%s)", k, v, data[k], raw)
					}
				}
				for _, f := range forbidden {
					if strings.Contains(raw, f) {
						t.Fatalf("log leaks %q: %s", f, raw)
					}
				}
			},
		}
	}

	scenarios := []tests.ApiScenario{
		scenario("domain only, lowercased",
			auth.AuthUser{Id: "provider-id-99", Name: "Jane Roe", Email: "Jane.Roe@Example.COM"},
			"example.com", false, "Jane", "jane.roe", "provider-id-99"),
		scenario("apple relay is flagged",
			auth.AuthUser{Id: "provider-id-98", Email: "x7k2@privaterelay.appleid.com"},
			"privaterelay.appleid.com", true, "x7k2", "provider-id-98"),
		scenario("no email logs none",
			auth.AuthUser{Id: "provider-id-97", Name: "No Mail"},
			"none", false, "provider-id-97", "No Mail"),
		scenario("a very long domain is capped at 253 characters",
			auth.AuthUser{Id: "provider-id-96", Email: "u@" + strings.Repeat("a", 400) + ".com"},
			strings.Repeat("a", 253), false, "provider-id-96"),
	}

	for _, s := range scenarios {
		s.Test(t)
	}
}
