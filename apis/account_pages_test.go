package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/tests"
)

// fork-local: the hosted pages behind the auth email links
func TestAccountPages(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	reset, _ := user.NewPasswordResetToken()
	verify, _ := user.NewVerificationToken()
	change, _ := user.NewEmailChangeToken("new@example.com")

	type want struct {
		status int
		parts  []string
		not    []string
	}

	cases := map[string]want{
		"/auth/confirm-password-reset/" + reset: {200, []string{`data-collection="users"`, `name="passwordConfirm"`, `/api/account-pages.js`}, []string{"/_/"}},
		"/auth/confirm-verification/" + verify:  {200, []string{`data-kind="confirm-verification"`, `data-collection="users"`}, nil},
		"/auth/confirm-email-change/" + change:  {200, []string{`data-kind="confirm-email-change"`, `name="password"`}, nil},
		// a token of another kind is not accepted, nor is garbage
		"/auth/confirm-password-reset/" + verify: {400, []string{"invalid or has expired"}, []string{"account-pages.js", `data-collection="users"`}},
		"/auth/confirm-verification/not-a-jwt":   {400, []string{"invalid or has expired"}, []string{"account-pages.js"}},
	}

	for path, w := range cases {
		s := tests.ApiScenario{
			Name:               path[:30],
			Method:             http.MethodGet,
			URL:                path,
			ExpectedStatus:     w.status,
			ExpectedContent:    w.parts,
			NotExpectedContent: w.not,
			ExpectedEvents:     map[string]int{"*": 0},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				csp := res.Header.Get("Content-Security-Policy")
				if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
					t.Fatalf("csp: %q", csp)
				}
				if res.Header.Get("Referrer-Policy") != "no-referrer" {
					t.Fatal("the token would leak in the Referer")
				}
			},
		}
		s.Test(t)
	}

	// the assets
	for _, p := range []string{"/api/account-pages.js", "/api/account-pages.css"} {
		(&tests.ApiScenario{
			Name: p, Method: http.MethodGet, URL: p,
			ExpectedStatus: 200, ExpectedContent: []string{" "}, ExpectedEvents: map[string]int{"*": 0},
		}).Test(t)
	}
}
