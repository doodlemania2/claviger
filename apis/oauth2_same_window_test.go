package apis_test

import (
	"crypto/sha256"
	"encoding/hex"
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
// and Apple's form_post) -> finish. Each "browser" is an http.Client with its
// own cookie jar that never follows redirects.

type sameWindowEnv struct {
	app *tests.TestApp
	srv *httptest.Server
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

	return &sameWindowEnv{app: app, srv: srv}
}

func newBrowser(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (env *sameWindowEnv) postJSON(t *testing.T, c *http.Client, path string, body any) (int, map[string]any, *http.Response) {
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

func startBody(link string) map[string]any {
	return map[string]any{
		"collection": "users", "provider": "apple", "codeVerifier": "verifier-1",
		"returnTo": "/oidc/login?authRequestID=abc", "linkToken": link,
	}
}

func (env *sameWindowEnv) start(t *testing.T, c *http.Client, link string) string {
	t.Helper()

	status, body, res := env.postJSON(t, c, "/api/oauth2-same-window/start", startBody(link))
	if status != 200 {
		t.Fatalf("start: %d %v", status, body)
	}

	state, _ := body["state"].(string)
	if !strings.HasPrefix(state, "clvsw_") || len(state) < 40 {
		t.Fatalf("start: state %q", state)
	}

	var bind *http.Cookie
	for _, ck := range res.Cookies() {
		if strings.HasPrefix(ck.Name, "claviger_oauth2b_") {
			bind = ck
		}
	}
	if bind == nil || !bind.HttpOnly || bind.Path != "/api/oauth2-same-window" || bind.SameSite != http.SameSiteLaxMode || bind.Value == "" {
		t.Fatalf("start: binding cookie %+v", bind)
	}

	return state
}

// the provider sends browser c back to /api/oauth2-redirect (GET)
func (env *sameWindowEnv) answer(t *testing.T, c *http.Client, q url.Values) *http.Response {
	t.Helper()

	res, err := c.Get(env.srv.URL + "/api/oauth2-redirect?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	return res
}

// the answer sends the browser back to its page with only the state, and the
// ticket as an HttpOnly cookie
func expectBack(t *testing.T, res *http.Response, state string) {
	t.Helper()

	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || loc != "/oidc/login?authRequestID=abc#oauth2="+state {
		t.Fatalf("redirect: %d %q", res.StatusCode, loc)
	}

	var ticket *http.Cookie
	for _, ck := range res.Cookies() {
		if strings.HasPrefix(ck.Name, "claviger_oauth2t_") {
			ticket = ck
		}
	}
	if ticket == nil || !ticket.HttpOnly || ticket.SameSite != http.SameSiteLaxMode || len(ticket.Value) < 30 || ticket.MaxAge <= 0 || ticket.MaxAge > 120 {
		t.Fatalf("redirect: ticket cookie %+v", ticket)
	}
}

func (env *sameWindowEnv) finish(t *testing.T, c *http.Client, state string) (int, map[string]any) {
	t.Helper()

	status, out, _ := env.postJSON(t, c, "/api/oauth2-same-window/finish", map[string]any{"state": state})

	return status, out
}

// put a cookie of an attempt into a browser by hand (a forged ticket or binding)
func (env *sameWindowEnv) plant(t *testing.T, c *http.Client, kind, state, value string) {
	t.Helper()

	sum := sha256.Sum256([]byte(state))
	u, _ := url.Parse(env.srv.URL + "/api/oauth2-same-window/finish")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: "claviger_oauth2" + kind + "_" + hex.EncodeToString(sum[:])[:16], Value: value, Path: "/api/oauth2-same-window"}})
}

func swCode(out map[string]any) string {
	b, _ := json.Marshal(out)
	return string(b)
}
func TestOAuth2SameWindowStartRefuses(t *testing.T) {
	env := newSameWindowEnv(t)
	c := newBrowser(t)

	base := func(k string, v any) map[string]any {
		b := startBody("")
		b[k] = v
		return b
	}

	for name, body := range map[string]map[string]any{
		"unknown collection":                 base("collection", "missing"),
		"not an auth collection":             base("collection", "demo1"),
		"provider not configured":            base("provider", "google"),
		"external return":                    base("returnTo", "https://evil.example.com/oidc/login"),
		"protocol-relative return":           base("returnTo", "//evil.example.com/oidc/login"),
		"backslash return":                   base("returnTo", "/\\evil.example.com/oidc/login"),
		"dot segments":                       base("returnTo", "/oidc/../_/"),
		"dot segments after":                 base("returnTo", "/oidc/login/../../_/"),
		"encoded dot segments":               base("returnTo", "/oidc/%2e%2e/_/"),
		"another /oidc/ path":                base("returnTo", "/oidc/.well-known/openid-configuration"),
		"admin UI":                           base("returnTo", "/_/"),
		"return with a fragment":             base("returnTo", "/oidc/login#x"),
		"no return":                          base("returnTo", ""),
		"a link token that is not a token":   base("linkToken", "not-a-token"),
		"a link token of another collection": base("linkToken", superuserToken(t, env)),
	} {
		status, out, _ := env.postJSON(t, c, "/api/oauth2-same-window/start", body)
		if status != 400 {
			t.Errorf("%s: status %d %v", name, status, out)
		}
	}

	// a cross-site form cannot start an attempt
	res, err := c.PostForm(env.srv.URL+"/api/oauth2-same-window/start", url.Values{"collection": {"users"}, "provider": {"apple"}, "returnTo": {"/oidc/login"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("form body: status %d", res.StatusCode)
	}

	// another site's script (Sec-Fetch-Site: cross-site) cannot start one either
	raw, _ := json.Marshal(startBody(""))
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/api/oauth2-same-window/start", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("cross-site script: status %d", res.StatusCode)
	}

	// the device page is an allowed return
	b := startBody("")
	b["returnTo"] = "/oidc/device/verify?ref=x"
	if status, out, _ := env.postJSON(t, c, "/api/oauth2-same-window/start", b); status != 200 {
		t.Errorf("device page: %d %v", status, out)
	}
}

func superuserToken(t *testing.T, env *sameWindowEnv) string {
	su, err := env.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestOAuth2SameWindowFlow(t *testing.T) {
	env := newSameWindowEnv(t)

	t.Run("one browser: start, answer, finish once", func(t *testing.T) {
		b := newBrowser(t)
		state := env.start(t, b, "")

		res := env.answer(t, b, url.Values{"state": {state}, "code": {"code-1"}})
		expectBack(t, res, state)
		if strings.Contains(res.Header.Get("Location"), "code-1") {
			t.Fatal("the code must not be in the page URL")
		}

		status, out := env.finish(t, b, state)
		if status != 200 || out["code"] != "code-1" || out["codeVerifier"] != "verifier-1" || out["provider"] != "apple" || out["collection"] != "users" {
			t.Fatalf("finish: %d %v", status, out)
		}

		// used once
		if status, out := env.finish(t, b, state); status != 400 || !strings.Contains(swCode(out), `"invalid"`) {
			t.Fatalf("second finish: %d %v", status, out)
		}
	})

	t.Run("a second answer for the same state spends the attempt", func(t *testing.T) {
		b := newBrowser(t)
		state := env.start(t, b, "")
		expectBack(t, env.answer(t, b, url.Values{"state": {state}, "code": {"code-1"}}), state)

		again := env.answer(t, newBrowser(t), url.Values{"state": {state}, "code": {"code-2"}})
		if loc := again.Header.Get("Location"); loc != "/oidc/login?authRequestID=abc#oauth2=expired" {
			t.Fatalf("second answer: %d %q", again.StatusCode, loc)
		}

		if status, out := env.finish(t, b, state); status != 400 {
			t.Fatalf("finish after a second answer should be refused: %d %v", status, out)
		}
	})

	// the attack: the attacker starts an attempt and gets the victim to sign in
	// at the provider with its state
	attackerStarts := func(t *testing.T) (attacker, victim *http.Client, state string) {
		attacker, victim = newBrowser(t), newBrowser(t)
		state = env.start(t, attacker, "")
		expectBack(t, env.answer(t, victim, url.Values{"state": {state}, "code": {"victims-code"}}), state)
		return attacker, victim, state
	}

	t.Run("started by one party, answered by another: the starter has no ticket", func(t *testing.T) {
		attacker, _, state := attackerStarts(t)

		status, out := env.finish(t, attacker, state)
		if status != 400 || !strings.Contains(swCode(out), `"other_browser"`) || strings.Contains(swCode(out), "victims-code") {
			t.Fatalf("attacker without a ticket: %d %v", status, out)
		}
	})

	t.Run("started by one party, answered by another: a forged ticket fails on a live attempt", func(t *testing.T) {
		attacker, _, state := attackerStarts(t)
		env.plant(t, attacker, "t", state, strings.Repeat("a", 40))

		status, out := env.finish(t, attacker, state)
		if status != 400 || !strings.Contains(swCode(out), `"other_browser"`) || strings.Contains(swCode(out), "victims-code") {
			t.Fatalf("attacker with a forged ticket: %d %v", status, out)
		}
	})

	t.Run("started by one party, answered by another: the answering browser has no binding", func(t *testing.T) {
		_, victim, state := attackerStarts(t)

		status, out := env.finish(t, victim, state)
		if status != 400 || !strings.Contains(swCode(out), `"other_browser"`) || strings.Contains(swCode(out), "victims-code") {
			t.Fatalf("victim without the binding: %d %v", status, out)
		}
	})

	t.Run("started by one party, answered by another: a race spends the attempt for both", func(t *testing.T) {
		attacker, victim, state := attackerStarts(t)

		s1, o1 := env.finish(t, victim, state)
		s2, o2 := env.finish(t, attacker, state)
		if s1 != 400 || s2 != 400 || strings.Contains(swCode(o1)+swCode(o2), "victims-code") {
			t.Fatalf("race: %d %v / %d %v", s1, o1, s2, o2)
		}
	})

	t.Run("Apple's form_post, and the link token comes back", func(t *testing.T) {
		u, err := env.app.FindAuthRecordByEmail("users", "test@example.com")
		if err != nil {
			t.Fatal(err)
		}
		link, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}

		b := newBrowser(t)
		state := env.start(t, b, link)

		form := url.Values{"state": {state}, "code": {"apple-code"}, "user": {`{"name":{"firstName":"A","lastName":"B"}}`}}
		res, err := b.PostForm(env.srv.URL+"/api/oauth2-redirect", form)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		expectBack(t, res, state)

		status, out := env.finish(t, b, state)
		if status != 200 || out["code"] != "apple-code" || out["linkToken"] != link {
			t.Fatalf("finish: %d %v", status, out)
		}
	})

	t.Run("two attempts in one browser keep their own cookies", func(t *testing.T) {
		b := newBrowser(t)
		s1 := env.start(t, b, "")
		s2 := env.start(t, b, "")
		expectBack(t, env.answer(t, b, url.Values{"state": {s1}, "code": {"c1"}}), s1)
		expectBack(t, env.answer(t, b, url.Values{"state": {s2}, "code": {"c2"}}), s2)

		if status, out := env.finish(t, b, s1); status != 200 || out["code"] != "c1" {
			t.Fatalf("first: %d %v", status, out)
		}
		if status, out := env.finish(t, b, s2); status != 200 || out["code"] != "c2" {
			t.Fatalf("second: %d %v", status, out)
		}
	})

	t.Run("the provider's error (cancelled at Apple)", func(t *testing.T) {
		b := newBrowser(t)
		state := env.start(t, b, "")
		expectBack(t, env.answer(t, b, url.Values{"state": {state}, "error": {"user_cancelled_authorize"}}), state)

		if status, out := env.finish(t, b, state); status != 400 || !strings.Contains(swCode(out), `"provider"`) {
			t.Fatalf("finish: %d %v", status, out)
		}
	})

	t.Run("finish before the provider answered", func(t *testing.T) {
		b := newBrowser(t)
		state := env.start(t, b, "")

		if status, _ := env.finish(t, b, state); status != 400 {
			t.Fatalf("finish: %d", status)
		}
	})

	t.Run("an unknown same-window state gets a page, not a dead end", func(t *testing.T) {
		res, err := newBrowser(t).Get(env.srv.URL + "/api/oauth2-redirect?state=clvsw_unknown&code=x")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 400 || res.Header.Get("Location") != "" || !strings.Contains(string(body), "no longer valid") ||
			res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("unknown state: %d %q", res.StatusCode, body)
		}
	})

	t.Run("a realtime (SDK) state still takes upstream's path", func(t *testing.T) {
		res := env.answer(t, newBrowser(t), url.Values{"state": {"someRealtimeClientId"}, "code": {"x"}})
		if loc := res.Header.Get("Location"); !strings.Contains(loc, "oauth2-done?r=failure") || strings.Contains(loc, "#oauth2=") {
			t.Fatalf("realtime state: %d %q", res.StatusCode, loc)
		}
	})
}

func TestOAuth2SameWindowPerIPCap(t *testing.T) {
	env := newSameWindowEnv(t)
	b := newBrowser(t)

	// 20 live attempts per IP. All of them are under a minute old, so the 21st
	// is refused rather than knocking out one in progress (the 30-a-minute rate
	// limit is not reached here)
	first := env.start(t, b, "")
	for i := 0; i < 19; i++ {
		env.start(t, b, "")
	}
	if status, out, _ := env.postJSON(t, b, "/api/oauth2-same-window/start", startBody("")); status != http.StatusTooManyRequests {
		t.Fatalf("21st young attempt: %d %v", status, out)
	}

	// the first attempt is still live
	res, err := b.Get(env.srv.URL + "/api/oauth2-redirect?state=" + first + "&code=x")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/oidc/login?authRequestID=abc#oauth2="+first {
		t.Fatalf("the first attempt should be untouched: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOAuth2SameWindowHTTPSCookies(t *testing.T) {
	env := newSameWindowEnv(t)
	env.app.Settings().Meta.AppURL = "https://sso.example.com"

	_, out, res := env.postJSON(t, newBrowser(t), "/api/oauth2-same-window/start", startBody(""))
	var bind *http.Cookie
	for _, ck := range res.Cookies() {
		if strings.HasPrefix(ck.Name, "__Host-claviger_oauth2b_") {
			bind = ck
		}
	}
	if bind == nil || !bind.Secure || !bind.HttpOnly || bind.Path != "/" || bind.Domain != "" {
		t.Fatalf("https binding cookie: %+v (%v)", bind, out)
	}
}
