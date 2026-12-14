package apis_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/captcha"
	"github.com/doodlemania2/claviger/tools/hook"
)

// ctxCaptcha is a provider that answers like a live one (a rejection) and
// fails like a cancelled call does when the context it got is already done.
type ctxCaptcha struct {
	mu   sync.Mutex
	hits int
}

func (f *ctxCaptcha) Name() string { return "turnstile" }

func (f *ctxCaptcha) Verify(ctx context.Context, _ captcha.Request) (captcha.Result, error) {
	f.mu.Lock()
	f.hits++
	f.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return captcha.Result{}, err
	}

	return captcha.Result{Reason: "invalid-input-response"}, nil
}

func (f *ctxCaptcha) Hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

func u9Scenario(name, body string, headers map[string]string, v *ctxCaptcha, cancelRequest bool) tests.ApiScenario {
	h := map[string]string{"Content-Type": "application/json"}
	for k, val := range headers {
		h[k] = val
	}

	return tests.ApiScenario{
		Name:    name,
		Method:  http.MethodPost,
		URL:     "/api/collections/users/request-password-reset",
		Body:    strings.NewReader(body),
		Headers: h,
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
			app.Settings().Captcha = core.CaptchaConfig{
				Provider: core.CaptchaProviderTurnstile, SiteKey: "site", SecretKey: "secret",
			}
			app.Settings().Captcha.Actions.ResetRequest = true
			apis.SetCaptchaVerifierForTest(app, v)

			if cancelRequest {
				// what a half-closed client connection does to the request context
				e.Router.Bind(&hook.Handler[*core.RequestEvent]{
					Id:       "u9CancelledContext",
					Priority: -10000,
					Func: func(re *core.RequestEvent) error {
						ctx, cancel := context.WithCancel(re.Request.Context())
						cancel()
						re.Request = re.Request.WithContext(ctx)
						return re.Next()
					},
				})
			}
		},
		ExpectedStatus:  http.StatusBadRequest,
		ExpectedContent: []string{`"captchaToken":{"code":"captcha_failed"`},
		ExpectedEvents:  map[string]int{},
	}
}

// TDP-1047 U9: an input the client controls must not turn the check into the
// provider-outage branch (which fails open by default).
func TestCaptchaOversizedTokenIsRejectedNotAnOutage(t *testing.T) {
	t.Parallel()

	v := &ctxCaptcha{}
	sc := u9Scenario("oversized body token", `{"email":"test@example.com","captchaToken":"`+strings.Repeat("a", 64<<10)+`"}`, nil, v, false)
	sc.AfterTestFunc = func(t testing.TB, app *tests.TestApp, res *http.Response) {
		if v.Hits() != 0 {
			t.Fatalf("an oversized token reached the provider (%d calls)", v.Hits())
		}
	}
	sc.Test(t)

	v2 := &ctxCaptcha{}
	sc = u9Scenario("oversized header token", `{"email":"test@example.com"}`,
		map[string]string{apis.CaptchaHeader: strings.Repeat("b", 9<<10)}, v2, false)
	sc.AfterTestFunc = func(t testing.TB, app *tests.TestApp, res *http.Response) {
		if v2.Hits() != 0 {
			t.Fatalf("an oversized header token reached the provider (%d calls)", v2.Hits())
		}
	}
	sc.Test(t)
}

func TestCaptchaClientDisconnectIsNotAnOutage(t *testing.T) {
	t.Parallel()

	v := &ctxCaptcha{}
	sc := u9Scenario("cancelled request context", `{"email":"test@example.com","captchaToken":"junk"}`, nil, v, true)
	sc.AfterTestFunc = func(t testing.TB, app *tests.TestApp, res *http.Response) {
		if v.Hits() != 1 {
			t.Fatalf("expected 1 provider call, got %d", v.Hits())
		}
	}
	sc.Test(t)
}
