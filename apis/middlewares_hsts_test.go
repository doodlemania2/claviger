package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/tests"
)

func TestSecurityHeadersHSTS(t *testing.T) {
	t.Parallel()

	scenarios := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"plain http has no HSTS", nil, ""},
		{"forwarded https gets HSTS", map[string]string{"X-Forwarded-Proto": "https"}, "max-age=15552000"},
		{"forwarded http has no HSTS", map[string]string{"X-Forwarded-Proto": "http"}, ""},
	}
	for _, s := range scenarios {
		(&tests.ApiScenario{
			Name:            s.name,
			Method:          http.MethodGet,
			URL:             "/api/health",
			Headers:         s.headers,
			ExpectedStatus:  200,
			ExpectedContent: []string{`"code":200`},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				if got := res.Header.Get("Strict-Transport-Security"); got != s.want {
					t.Fatalf("Strict-Transport-Security = %q, want %q", got, s.want)
				}
			},
		}).Test(t)
	}
}

func TestSecurityHeadersHSTSCanBeSwitchedOff(t *testing.T) {
	t.Setenv("CLAVIGER_HSTS", "off")

	(&tests.ApiScenario{
		Name:            "HSTS off",
		Method:          http.MethodGet,
		URL:             "/api/health",
		Headers:         map[string]string{"X-Forwarded-Proto": "https"},
		ExpectedStatus:  200,
		ExpectedContent: []string{`"code":200`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
			if got := res.Header.Get("Strict-Transport-Security"); got != "" {
				t.Fatalf("Strict-Transport-Security = %q, want none", got)
			}
		},
	}).Test(t)
}
