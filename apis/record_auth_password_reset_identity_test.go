package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// fork-local: request-password-reset-by-identity
func TestRecordRequestPasswordResetByIdentity(t *testing.T) {
	t.Parallel()

	sent := func(to string) func(t testing.TB, app *tests.TestApp, res *http.Response) {
		return func(t testing.TB, app *tests.TestApp, res *http.Response) {
			m := app.TestMailer.LastMessage()
			if app.TestMailer.TotalSend() != 1 || len(m.To) != 1 || m.To[0].Address != to {
				t.Fatalf("expected one reset email to %s, got %d %v", to, app.TestMailer.TotalSend(), m.To)
			}
			if !strings.Contains(m.HTML, "/auth/confirm-password-reset/") {
				t.Fatalf("not a reset email with the hosted link:\n%s", m.HTML)
			}
		}
	}

	nothingSent := func(t testing.TB, app *tests.TestApp, res *http.Response) {
		if n := app.TestMailer.TotalSend(); n != 0 {
			t.Fatalf("expected no email, got %d", n)
		}
	}

	scenarios := []tests.ApiScenario{
		{
			Name:            "empty identity",
			Method:          http.MethodPost,
			URL:             "/api/collections/clients/request-password-reset-by-identity",
			Body:            strings.NewReader(`{"identity":""}`),
			ExpectedStatus:  400,
			ExpectedContent: []string{`"identity"`},
			ExpectedEvents:  map[string]int{"*": 0},
		},
		{
			Name:            "collection without password sign-in",
			Method:          http.MethodPost,
			URL:             "/api/collections/nologin/request-password-reset-by-identity",
			Body:            strings.NewReader(`{"identity":"test@example.com"}`),
			ExpectedStatus:  400,
			ExpectedContent: []string{`"data":{}`},
			ExpectedEvents:  map[string]int{"*": 0},
		},
		{
			Name:           "by username",
			Method:         http.MethodPost,
			URL:            "/api/collections/clients/request-password-reset-by-identity",
			Body:           strings.NewReader(`{"identity":"clients57772"}`),
			Delay:          100 * time.Millisecond,
			ExpectedStatus: 204,
			ExpectedEvents: map[string]int{
				"*":                                   0,
				"OnRecordRequestPasswordResetRequest": 1,
				"OnMailerSend":                        1,
				"OnMailerRecordPasswordResetSend":     1,
			},
			AfterTestFunc: sent("test@example.com"),
		},
		{
			Name:           "by email",
			Method:         http.MethodPost,
			URL:            "/api/collections/users/request-password-reset-by-identity",
			Body:           strings.NewReader(`{"identity":"test@example.com"}`),
			Delay:          100 * time.Millisecond,
			ExpectedStatus: 204,
			ExpectedEvents: map[string]int{
				"*":                                   0,
				"OnRecordRequestPasswordResetRequest": 1,
				"OnMailerSend":                        1,
				"OnMailerRecordPasswordResetSend":     1,
			},
			AfterTestFunc: sent("test@example.com"),
		},
		{
			Name:           "unknown identity: the same answer, no email",
			Method:         http.MethodPost,
			URL:            "/api/collections/clients/request-password-reset-by-identity",
			Body:           strings.NewReader(`{"identity":"nobody"}`),
			Delay:          100 * time.Millisecond,
			ExpectedStatus: 204,
			ExpectedEvents: map[string]int{"*": 0},
			AfterTestFunc:  nothingSent,
		},
		{
			Name:   "an account without an email address: the same answer, no email",
			Method: http.MethodPost,
			URL:    "/api/collections/clients/request-password-reset-by-identity",
			Body:   strings.NewReader(`{"identity":"kid123"}`),
			Delay:  100 * time.Millisecond,
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
				col, err := app.FindCollectionByNameOrId("clients")
				if err != nil {
					t.Fatal(err)
				}
				r := core.NewRecord(col)
				r.Set("username", "kid123")
				r.SetPassword("1234567890")
				if err := app.SaveNoValidate(r); err != nil {
					t.Fatal(err)
				}
			},
			ExpectedStatus: 204,
			ExpectedEvents: map[string]int{"*": 0},
			AfterTestFunc:  nothingSent,
		},
	}

	for _, s := range scenarios {
		s.Test(t)
	}
}
