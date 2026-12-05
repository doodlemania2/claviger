package apis_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// fork-local (#186): the same-window OAuth2 flow of the hosted sign-in pages,
// end to end over HTTP with real cookies: start -> /api/oauth2-redirect (GET
// and Apple's form_post) -> finish.

type sameWindowEnv struct {
	srv    *httptest.Server
	client *http.Client // keeps cookies, never follows redirects
}

func newSameWindowEnv(t *testing.T) *sameWindowEnv {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)

	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.MFA.Enabled = false
	col.OAuth2.Enabled = true
	col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "apple", ClientId: "123", ClientSecret: "456"}}
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: r}
	var mux http.Handler
	if err := app.OnServe().Trigger(se, func(e *core.ServeEvent) error {
		mux, err = e.Router.BuildMux()
		return err
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return &sameWindowEnv{srv: srv, client: newSameWindowClient(t)}
}

func newSameWindowClient(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (env *sameWindowEnv) post(t *testing.T, c *http.Client, path string, body any) (int, map[string]any, *http.Response) {
	t.Helper()

	raw, _ := json.Marshal(body)
	res, err := c.Post(env.srv.URL+path, "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	out := map[string]any{}
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &out)

	return res.StatusCode, out, res
}

func (env *sameWindowEnv) start(t *testing.T, c *http.Client, link string) string {
	t.Helper()

	status, body, res := env.post(t, c, "/api/oauth2-same-window/start", map[string]any{
		"collection": "users", "provider": "apple", "codeVerifier": "verifier-1",
		"returnTo": "/oidc/login?authRequestID=abc", "linkToken": link,
	})
	if status != 200 {
		t.Fatalf("start: %d %v", status, body)
	}

	state, _ := body["state"].(string)
	if !strings.HasPrefix(state, "clvsw_") || len(state) < 40 {
		t.Fatalf("start: state %q", state)
	}

	var bind *http.Cookie
	for _, ck := range res.Cookies() {
		if ck.Name == "claviger_oauth2_bind" {
			bind = ck
		}
	}
	if bind == nil || !bind.HttpOnly || bind.Path != "/api/oauth2-same-window" || bind.SameSite != http.SameSiteLaxMode || bind.Value == "" {
		t.Fatalf("start: binding cookie %+v", bind)
	}

	return state
}

func (env *sameWindowEnv) redirectGET(t *testing.T, q url.Values) *http.Response {
	t.Helper()

	// the provider's redirect carries no cookie of ours (a fresh client)
	res, err := newSameWindowClient(t).Get(env.srv.URL + "/api/oauth2-redirect?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	return res
}

func TestOAuth2SameWindowStartRefuses(t *testing.T) {
	env := newSameWindowEnv(t)

	for name, body := range map[string]map[string]any{
		"unknown collection":       {"collection": "missing", "provider": "apple", "returnTo": "/oidc/login"},
		"not an auth collection":   {"collection": "demo1", "provider": "apple", "returnTo": "/oidc/login"},
		"provider not configured":  {"collection": "users", "provider": "google", "returnTo": "/oidc/login"},
		"external return":          {"collection": "users", "provider": "apple", "returnTo": "https://evil.example.com/oidc/login"},
		"protocol-relative return": {"collection": "users", "provider": "apple", "returnTo": "//evil.example.com/oidc/login"},
		"return outside /oidc/":    {"collection": "users", "provider": "apple", "returnTo": "/_/"},
		"return with a fragment":   {"collection": "users", "provider": "apple", "returnTo": "/oidc/login#x"},
		"no return":                {"collection": "users", "provider": "apple"},
	} {
		status, out, _ := env.post(t, env.client, "/api/oauth2-same-window/start", body)
		if status != 400 {
			t.Errorf("%s: status %d %v", name, status, out)
		}
	}
}

func TestOAuth2SameWindowFlow(t *testing.T) {
	env := newSameWindowEnv(t)

	t.Run("GET answer, then finish once with the same browser", func(t *testing.T) {
		state := env.start(t, env.client, "")

		res := env.redirectGET(t, url.Values{"state": {state}, "code": {"code-1"}})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("redirect: %d", res.StatusCode)
		}
		if loc := res.Header.Get("Location"); loc != "/oidc/login?authRequestID=abc#oauth2="+state {
			t.Fatalf("redirect: location %q", loc)
		}
		if strings.Contains(res.Header.Get("Location"), "code-1") {
			t.Fatal("the code must not travel in the URL")
		}

		// a second answer for the same state is refused
		if again := env.redirectGET(t, url.Values{"state": {state}, "code": {"code-2"}}); again.StatusCode == http.StatusSeeOther &&
			strings.Contains(again.Header.Get("Location"), "#oauth2=") {
			t.Fatal("a state was answered twice")
		}

		status, out, _ := env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 200 || out["code"] != "code-1" || out["codeVerifier"] != "verifier-1" || out["provider"] != "apple" || out["collection"] != "users" {
			t.Fatalf("finish: %d %v", status, out)
		}

		// used once
		status, out, _ = env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 400 || !strings.Contains(swJSON(out), `"invalid"`) {
			t.Fatalf("second finish: %d %v", status, out)
		}
	})

	t.Run("Apple's form_post, and the link token comes back", func(t *testing.T) {
		state := env.start(t, env.client, "the-account-token")

		form := url.Values{"state": {state}, "code": {"apple-code"}, "user": {`{"name":{"firstName":"A","lastName":"B"}}`}}
		res, err := newSameWindowClient(t).PostForm(env.srv.URL+"/api/oauth2-redirect", form)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther || !strings.HasSuffix(res.Header.Get("Location"), "#oauth2="+state) {
			t.Fatalf("form_post: %d %q", res.StatusCode, res.Header.Get("Location"))
		}

		status, out, _ := env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 200 || out["code"] != "apple-code" || out["linkToken"] != "the-account-token" {
			t.Fatalf("finish: %d %v", status, out)
		}
	})

	t.Run("another browser cannot redeem the state, and the attempt is spent", func(t *testing.T) {
		state := env.start(t, env.client, "")
		env.redirectGET(t, url.Values{"state": {state}, "code": {"code-3"}})

		status, out, _ := env.post(t, newSameWindowClient(t), "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 400 || !strings.Contains(swJSON(out), `"other_browser"`) || strings.Contains(swJSON(out), "code-3") {
			t.Fatalf("other browser: %d %v", status, out)
		}

		status, _, _ = env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 400 {
			t.Fatalf("the attempt should be spent after a failed redeem: %d", status)
		}
	})

	t.Run("the provider's error (cancelled at Apple)", func(t *testing.T) {
		state := env.start(t, env.client, "")
		env.redirectGET(t, url.Values{"state": {state}, "error": {"user_cancelled_authorize"}})

		status, out, _ := env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 400 || !strings.Contains(swJSON(out), `"provider"`) {
			t.Fatalf("finish: %d %v", status, out)
		}
	})

	t.Run("finish before the provider answered", func(t *testing.T) {
		state := env.start(t, env.client, "")

		status, _, _ := env.post(t, env.client, "/api/oauth2-same-window/finish", map[string]any{"state": state})
		if status != 400 {
			t.Fatalf("finish: %d", status)
		}
	})

	t.Run("an unknown same-window state ends on the failure page", func(t *testing.T) {
		res := env.redirectGET(t, url.Values{"state": {"clvsw_unknown"}, "code": {"x"}})
		if loc := res.Header.Get("Location"); !strings.Contains(loc, "oauth2-done?r=failure") {
			t.Fatalf("unknown state: %d %q", res.StatusCode, loc)
		}
	})

	t.Run("a realtime (SDK) state still takes upstream's path", func(t *testing.T) {
		res := env.redirectGET(t, url.Values{"state": {"someRealtimeClientId"}, "code": {"x"}})
		if loc := res.Header.Get("Location"); !strings.Contains(loc, "oauth2-done?r=failure") || strings.Contains(loc, "#oauth2=") {
			t.Fatalf("realtime state: %d %q", res.StatusCode, loc)
		}
	})
}

func swJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
