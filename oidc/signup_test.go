package oidc_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Claviger #155: "Create account" on the hosted sign-in page.

func setUsersCreateRule(t *testing.T, e *env, rule *string) {
	t.Helper()

	users, err := e.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.CreateRule = rule
	if err := e.app.Save(users); err != nil {
		t.Fatal(err)
	}
}

func strPtr(s string) *string { return &s }

// loginPageBody opens the sign-in page of a fresh authorize request.
func loginPageBody(t *testing.T, e *env, clientID string) (*browser, string, pkce, string) {
	t.Helper()

	b := e.browser()
	reqID, p := b.startAuthorize(clientID, authOpts{})

	rec := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)
	if rec.Code != 200 {
		t.Fatalf("login page: %d %s", rec.Code, rec.Body.String())
	}

	return b, reqID, p, rec.Body.String()
}

func TestSignUpLinkFollowsTheCreateRule(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})

	for _, tc := range []struct {
		name string
		rule *string
		want bool
	}{
		{"nil rule: superusers only", nil, false},
		{"empty rule: anyone", strPtr(""), true},
		{"a rule that needs a signed-in user", strPtr(`@request.auth.id != ""`), false},
		{"a rule a guest does satisfy", strPtr(`@request.auth.id = ""`), true},
		{"a rule that needs a field the guest has not typed yet", strPtr(`@request.body.inviteCode = "x"`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setUsersCreateRule(t, e, tc.rule)

			_, _, _, body := loginPageBody(t, e, clientID)

			if got := strings.Contains(body, `id="signupRow"`); got != tc.want {
				t.Fatalf("the Create account link shown = %v, want %v", got, tc.want)
			}

			if got := strings.Contains(body, `<form id="signup"`); got != tc.want {
				t.Fatalf("the sign-up form rendered = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSignUpFormHasNameFieldOnlyWhereTheCollectionHasOne(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})
	setUsersCreateRule(t, e, strPtr(""))

	_, _, _, body := loginPageBody(t, e, clientID)
	if !strings.Contains(body, `name="name"`) || !strings.Contains(body, `name="email"`) ||
		!strings.Contains(body, `autocomplete="new-password"`) {
		t.Fatalf("the form lacks its fields: %s", body)
	}

	users, err := e.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.Fields.RemoveByName("name")
	if err := e.app.Save(users); err != nil {
		t.Fatal(err)
	}

	_, _, _, body = loginPageBody(t, e, clientID)
	if strings.Contains(body, `name="name"`) || !strings.Contains(body, `<form id="signup"`) {
		t.Fatal("no name field without the collection field")
	}
}

func TestSignUpPageKeepsTheStrictPolicy(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})
	setUsersCreateRule(t, e, strPtr(""))

	b := e.browser()
	reqID, _ := b.startAuthorize(clientID, authOpts{})
	rec := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)

	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("policy: %s", csp)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `id="signup"`) {
		t.Fatal("the test needs the sign-up form on the page")
	}

	// no inline script (the i18n block is JSON data, not script), no inline handler, no inline style
	for _, m := range regexp.MustCompile(`(?is)<script\b([^>]*)>`).FindAllStringSubmatch(body, -1) {
		if !strings.Contains(m[1], "src=") && !strings.Contains(m[1], `type="application/json"`) {
			t.Fatalf("inline script on the page: %s", m[0])
		}
	}

	if regexp.MustCompile(`(?i)\son[a-z]+\s*=|\sstyle\s*=|javascript:`).MatchString(body) {
		t.Fatalf("inline handler or style on the page: %s", body)
	}

	// the script is served with the page's versioned URL and carries the sign-up code
	js := b.do("GET", "/oidc/assets/login.js", nil, nil).Body.String()
	for _, want := range []string{`post("/records"`, `getCaptchaToken("signup")`, "js.signup.failed"} {
		if !strings.Contains(js, want) {
			t.Fatalf("login.js lacks %q", want)
		}
	}
}

func TestSignUpCreatesTheAccountAndContinuesTheAuthRequest(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})
	setUsersCreateRule(t, e, strPtr(""))

	b, reqID, p, _ := loginPageBody(t, e, clientID)

	// what the page script does: the records API, then the password sign-in, then finish
	status, out := b.json("POST", "/api/collections/users/records", map[string]any{
		"email": "new.person@example.com", "password": "a-fine-password-1", "passwordConfirm": "a-fine-password-1", "name": "New Person",
	}, nil)
	if status != 200 {
		t.Fatalf("create: %d %v", status, out)
	}

	status, out = b.json("POST", "/api/collections/users/auth-with-password",
		map[string]any{"identity": "new.person@example.com", "password": "a-fine-password-1"}, nil)
	if status != 200 {
		t.Fatalf("sign in: %d %v", status, out)
	}

	token := out["token"].(string)

	status, out = b.finish(reqID, token)
	if status != 200 {
		t.Fatalf("finish: %d %v", status, out)
	}

	u := b.resume(out["redirect"].(string))
	code := u.Query().Get("code")

	if code == "" || u.Query().Get("state") != "state-0123456789" {
		t.Fatalf("the same authorize request must continue to the client: %s", u)
	}

	rec, err := e.app.FindAuthRecordByEmail("users", "new.person@example.com")
	if err != nil {
		t.Fatal(err)
	}

	if rec.Verified() {
		t.Fatal("a new account is not verified")
	}

	// the ID token carries the new account with email_verified=false
	tokens := e.mustExchange(clientID, "", loginResult{code: code, pkce: p})
	_, claims := decodeJWT(t, tokens["id_token"].(string))

	if verified, _ := claims["email_verified"].(bool); claims["sub"] != rec.Id || verified {
		t.Fatalf("claims: %v", claims)
	}
}

func TestSignUpRejectsWeakPasswordsAndMismatches(t *testing.T) {
	e := newEnv(t)
	setUsersCreateRule(t, e, strPtr(""))

	b := e.browser()

	status, out := b.json("POST", "/api/collections/users/records", map[string]any{
		"email": "short@example.com", "password": "short", "passwordConfirm": "short",
	}, nil)

	data, _ := out["data"].(map[string]any)
	if status != 400 || data["password"] == nil {
		t.Fatalf("a password under the collection's minimum: %d %v", status, out)
	}

	status, out = b.json("POST", "/api/collections/users/records", map[string]any{
		"email": "mismatch@example.com", "password": "a-fine-password-1", "passwordConfirm": "another-password-2",
	}, nil)

	data, _ = out["data"].(map[string]any)
	if status != 400 || data["passwordConfirm"] == nil {
		t.Fatalf("mismatch: %d %v", status, out)
	}

	if _, err := e.app.FindAuthRecordByEmail("users", "short@example.com"); err == nil {
		t.Fatal("nothing may be created when validation fails")
	}

	// the page tells the person the rule, and never the raw server text
	js := b.do("GET", "/oidc/assets/login.js", nil, nil).Body.String()
	if !strings.Contains(js, `"js.signup.passwordMin"`) || !strings.Contains(js, `"js.signup.passwordRule"`) {
		t.Fatal("login.js must answer a rejected password with the catalog text")
	}
}

func TestSignUpDoesNotRevealWhetherAnAccountExists(t *testing.T) {
	e := newEnv(t)
	setUsersCreateRule(t, e, strPtr(""))

	b := e.browser()
	js := b.do("GET", "/oidc/assets/login.js", nil, nil).Body.String()

	// the page's answer to any failure that is not a password or an address-format problem is one text
	// whatever the server said: it never branches on the "taken" code or shows the server's message
	if strings.Contains(js, "validation_not_unique") {
		t.Fatal("the sign-up page must not branch on the server's reason for refusing an address")
	}

	start := strings.Index(js, "function signupError(r)")
	end := strings.Index(js[start:], "\n}\n")

	if start < 0 || end < 0 {
		t.Fatal("signupError not found")
	}

	if body := js[start : start+end]; strings.Contains(body, ".message") || !strings.Contains(body, `return t("js.signup.failed")`) {
		t.Fatalf("signupError must end in the one generic text and not print server messages:\n%s", body)
	}

	// the records API itself is unchanged: a taken address is a field error there (a deliberate non-goal of the page)
	first := map[string]any{"email": "dup@example.com", "password": "a-fine-password-1", "passwordConfirm": "a-fine-password-1"}
	if status, out := b.json("POST", "/api/collections/users/records", first, nil); status != 200 {
		t.Fatalf("first create: %d %v", status, out)
	}

	status, out := b.json("POST", "/api/collections/users/records", first, nil)
	data, _ := out["data"].(map[string]any)

	if status != 400 || data["email"] == nil {
		t.Fatalf("second create: %d %v", status, out)
	}
}

func TestSignUpNeedsTheSignUpCaptchaWhenEnabled(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})
	setUsersCreateRule(t, e, strPtr(""))

	fake := requireCaptchaFor(t, e, core.CaptchaActions{SignUp: true})

	// the page: widget domains in the policy, since this page performs the action
	b, _, _, body := loginPageBody(t, e, clientID)
	if !strings.Contains(body, `id="signup"`) {
		t.Fatal("the sign-up form must be on the page")
	}

	reqID, _ := b.startAuthorize(clientID, authOpts{})
	rec := b.do("GET", "/oidc/login?authRequestID="+url.QueryEscape(reqID), nil, nil)

	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self' https://challenges.cloudflare.com;") ||
		strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("policy: %s", csp)
	}

	account := map[string]any{"email": "bot@example.com", "password": "a-fine-password-1", "passwordConfirm": "a-fine-password-1"}

	status, out := b.json("POST", "/api/collections/users/records", account, nil)
	if status != 400 || !strings.Contains(jsonString(out), "captcha_failed") {
		t.Fatalf("without a token: %d %v", status, out)
	}

	status, out = b.json("POST", "/api/collections/users/records", account, map[string]string{"X-Captcha-Token": "wrong"})
	if status != 400 || !strings.Contains(jsonString(out), "captcha_failed") {
		t.Fatalf("with a bad token: %d %v", status, out)
	}

	if _, err := e.app.FindAuthRecordByEmail("users", "bot@example.com"); err == nil {
		t.Fatal("no account without a passing captcha")
	}

	status, out = b.json("POST", "/api/collections/users/records", account, map[string]string{"X-Captcha-Token": "good-token"})
	if status != 200 {
		t.Fatalf("with the right token: %d %v", status, out)
	}

	if fake.last.Action != core.CaptchaActionSignUp {
		t.Fatalf("the provider was asked about %q", fake.last.Action)
	}

	// the script asks for the "signup" token first, then the "login" one
	js := b.do("GET", "/oidc/assets/login.js", nil, nil).Body.String()
	if !strings.Contains(js, `getCaptchaToken("signup")`) {
		t.Fatal("login.js must ask for a sign-up captcha")
	}
}

func TestSignUpUsesTheRecordCreationRateLimit(t *testing.T) {
	e := newEnv(t)
	setUsersCreateRule(t, e, strPtr(""))

	e.app.Settings().RateLimits.Enabled = true
	e.app.Settings().RateLimits.Rules = []core.RateLimitRule{{Label: "users:create", Duration: 3600, MaxRequests: 2}}

	if err := e.app.Save(e.app.Settings()); err != nil {
		t.Fatal(err)
	}

	b := e.browser()

	var last int

	for i, email := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		last, _ = b.json("POST", "/api/collections/users/records", map[string]any{
			"email": email, "password": "a-fine-password-1", "passwordConfirm": "a-fine-password-1",
		}, nil)

		if i < 2 && last != 200 {
			t.Fatalf("create %d: %d", i, last)
		}
	}

	if last != 429 {
		t.Fatalf("the third sign-up in the window must be refused, got %d", last)
	}
}

func TestSignUpAsksForTheVerificationEmailOnlyWithSMTP(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true, "public": true})
	setUsersCreateRule(t, e, strPtr(""))

	_, _, _, body := loginPageBody(t, e, clientID)
	if !strings.Contains(body, `data-verify=""`) {
		t.Fatalf("no SMTP: the page must not ask for the email: %s", body)
	}

	e.app.Settings().SMTP.Enabled = true
	if err := e.app.Save(e.app.Settings()); err != nil {
		t.Fatal(err)
	}

	_, _, _, body = loginPageBody(t, e, clientID)
	if !strings.Contains(body, `data-verify="1"`) {
		t.Fatal("SMTP on: the page asks for the verification email")
	}

	// the request the page makes sends it, through the ordinary endpoint
	b := e.browser()
	if status, out := b.json("POST", "/api/collections/users/records", map[string]any{
		"email": "verify.me@example.com", "password": "a-fine-password-1", "passwordConfirm": "a-fine-password-1",
	}, nil); status != 200 {
		t.Fatalf("create: %d %v", status, out)
	}

	if status, _ := b.json("POST", "/api/collections/users/request-verification", map[string]any{"email": "verify.me@example.com"}, nil); status != 204 {
		t.Fatalf("request-verification: %d", status)
	}
}
