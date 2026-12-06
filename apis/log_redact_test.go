package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// The request logger must not store token-bearing query values (#187).
func TestRequestLogRedactsTokenParams(t *testing.T) {
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6ImFAYi5jIn0.sig"

	logCount := func(app *tests.TestApp) int {
		var n int
		_ = app.AuxDB().NewQuery("SELECT COUNT(*) FROM _logs").Row(&n)
		return n
	}

	scenario := tests.ApiScenario{
		Name:   "end_session URL is logged without the id token",
		Method: http.MethodGet,
		URL:    "/oidc/end_session?id_token_hint=" + jwt + "&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye",
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
			s := app.Settings()
			s.Logs.MaxDays = 1
			if err := app.Save(s); err != nil {
				t.Fatal(err)
			}
			e.Router.GET("/oidc/end_session", func(re *core.RequestEvent) error {
				return re.NoContent(http.StatusNoContent)
			})
		},
		WaitFor:        func(app *tests.TestApp) bool { return logCount(app) > 0 },
		ExpectedStatus: http.StatusNoContent,
		ExpectedEvents: map[string]int{"OnModelValidate": 1, "OnModelCreate": 1, "OnModelCreateExecute": 1, "OnModelAfterCreateSuccess": 1},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
			var rows []struct {
				Message string `db:"message"`
				Data    string `db:"data"`
			}
			if err := app.AuxDB().NewQuery("SELECT message, data FROM _logs").All(&rows); err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				t.Fatal("no request log written")
			}
			for _, r := range rows {
				all := r.Message + r.Data
				if strings.Contains(all, "eyJhbGci") {
					t.Fatalf("token leaked into log: %s", all)
				}
				if !strings.Contains(all, "id_token_hint=REDACTED") || !strings.Contains(all, "post_logout_redirect_uri=") {
					t.Fatalf("expected redacted value with kept names: %s", all)
				}
			}
		},
	}

	scenario.Test(t)
}
