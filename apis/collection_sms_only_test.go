package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// One create call carries an SMS-only auth collection (#180): the caller's
// email field with required:false is honoured, smsOtp is on with sign-up, and
// password auth is off.
func TestCollectionCreateSMSOnly(t *testing.T) {
	t.Parallel()

	scenario := tests.ApiScenario{
		Name:   "single call creates an SMS-only auth collection",
		Method: http.MethodPost,
		URL:    "/api/collections",
		Body: strings.NewReader(`{
			"name":"sms_only_users",
			"type":"auth",
			"fields":[
				{"type":"email","name":"email","required":false},
				{"type":"text","name":"phone"},
				{"type":"bool","name":"phoneVerified"}
			],
			"indexes":["CREATE UNIQUE INDEX ` + "`idx_sms_only_phone`" + ` ON ` + "`sms_only_users`" + ` (` + "`phone`" + `)"],
			"passwordAuth":{"enabled":false},
			"smsOtp":{"enabled":true,"phoneField":"phone","verifiedField":"phoneVerified","allowedRegions":["US"],"signUp":true}
		}`),
		Headers: map[string]string{
			"Authorization": "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InN5d2JoZWNuaDQ2cmhtMCIsInR5cGUiOiJhdXRoIiwiY29sbGVjdGlvbklkIjoicGJjXzMxNDI2MzU4MjMiLCJleHAiOjI1MjQ2MDQ0NjEsInJlZnJlc2hhYmxlIjp0cnVlfQ.UXgO3j-0BumcugrFjbd7j0M4MQvbrLggLlcu_YNGjoY",
		},
		ExpectedStatus:  200,
		ExpectedContent: []string{`"name":"sms_only_users"`},
		ExpectedEvents: map[string]int{
			"*":                              0,
			"OnCollectionCreateRequest":      1,
			"OnCollectionCreate":             1,
			"OnCollectionCreateExecute":      1,
			"OnCollectionAfterCreateSuccess": 1,
			"OnCollectionValidate":           1,
			"OnModelCreate":                  1,
			"OnModelCreateExecute":           1,
			"OnModelAfterCreateSuccess":      1,
			"OnModelValidate":                1,
		},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
			c, err := app.FindCollectionByNameOrId("sms_only_users")
			if err != nil {
				t.Fatal(err)
			}
			email, _ := c.Fields.GetByName(core.FieldNameEmail).(*core.EmailField)
			if email == nil || email.Required || !email.System {
				t.Fatalf("expected a system, not required email field, got %#v", email)
			}
			if !c.SMSOTP.Enabled || !c.SMSOTP.SignUp {
				t.Fatalf("expected smsOtp enabled with signUp, got %#v", c.SMSOTP)
			}
			if c.PasswordAuth.Enabled {
				t.Fatal("expected password auth off")
			}
		},
	}

	scenario.Test(t)
}
