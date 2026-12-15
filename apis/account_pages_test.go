package apis_test

import (
	"encoding/base64"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// fork-local: the hosted pages behind the auth email links
func TestAccountPages(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	fixPasskeyResetSecret(t, app)

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	reset, _ := user.NewPasswordResetToken()
	verify, _ := user.NewVerificationToken()
	change, _ := user.NewEmailChangeToken("new@example.com")
	passkeyReset, _ := user.NewPasskeyResetToken()
	b64 := base64.RawURLEncoding.EncodeToString
	forged := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		b64([]byte(`{"type":"passkeyReset","collectionId":"`+user.Collection().Id+`","id":"`+user.Id+`","email":"evil@example.com","exp":4102444800}`)) + ".c2ln"

	type want struct {
		status int
		parts  []string
		not    []string
	}

	cases := map[string]want{
		"/auth/confirm-password-reset/" + reset: {200, []string{`data-collection="users"`, `name="passwordConfirm"`, `/api/account-pages.js`}, []string{"/_/"}},
		"/auth/confirm-verification/" + verify:  {200, []string{`data-kind="confirm-verification"`, `data-collection="users"`}, nil},
		"/auth/confirm-email-change/" + change:  {200, []string{`data-kind="confirm-email-change"`, `name="password"`}, nil},
		"/auth/confirm-passkey-reset/" + passkeyReset: {200, []string{
			`data-kind="confirm-passkey-reset"`, `data-collection="users"`, `<strong>test@example.com</strong>`,
			`name="credentialName"`, `name="totpCode"`, `id="totpField" hidden`, `href="/passkeys?collection=users"`, `/api/account-pages.js`,
			// the refused-domain help (an RP ID this browser cannot use): hidden until needed, in the page language
			`id="otherBrowser" hidden`, `Open this link in Chrome, Edge or Safari`, `id="copyLink"`, `Copy link`,
			`cannot use passkeys for {domain} yet`,
		}, []string{"/_/", "<script>"}},
		// a token with a forged signature is not accepted, whatever it claims
		"/auth/confirm-passkey-reset/" + forged: {400, []string{"invalid or has expired"}, []string{"account-pages.js", "evil@example.com"}},
		// a token of another kind is not accepted, nor is garbage
		"/auth/confirm-passkey-reset/" + reset:   {400, []string{"invalid or has expired"}, []string{"account-pages.js", `name="credentialName"`}},
		"/auth/confirm-passkey-reset/not-a-jwt":  {400, []string{"invalid or has expired"}, []string{"account-pages.js"}},
		"/auth/confirm-password-reset/" + verify: {400, []string{"invalid or has expired"}, []string{"account-pages.js", `data-collection="users"`}},
		"/auth/confirm-verification/not-a-jwt":   {400, []string{"invalid or has expired"}, []string{"account-pages.js"}},
	}

	for path, w := range cases {
		s := tests.ApiScenario{
			Name:   path[:30],
			Method: http.MethodGet,
			URL:    path,
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
				fixPasskeyResetSecret(t, app)
			},
			ExpectedStatus:     w.status,
			ExpectedContent:    w.parts,
			NotExpectedContent: w.not,
			ExpectedEvents:     map[string]int{"*": 0},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
				csp := res.Header.Get("Content-Security-Policy")
				if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
					t.Fatalf("csp: %q", csp)
				}
				if res.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("cache-control: %q", res.Header.Get("Cache-Control"))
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

// fork-local: the account pages' <title> carries the operator's app name,
// HTML-escaped, and is not hard-coded to Claviger.
func TestAccountPageTitleCarriesTheOperatorsAppName(t *testing.T) {
	t.Parallel()

	hostile := `A</title><script>alert(1)</script>`

	for name, want := range map[string]string{
		"Grace Church": "Grace Church</title>",
		hostile:        "A&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;</title>",
	} {
		name, want := name, want

		(&tests.ApiScenario{
			Name:   name,
			Method: http.MethodGet,
			URL:    "/auth/confirm-verification/not-a-jwt",
			BeforeTestFunc: func(t testing.TB, app *tests.TestApp, e *core.ServeEvent) {
				app.Settings().Meta.AppName = name
				if err := app.Save(app.Settings()); err != nil {
					t.Fatal(err)
				}
			},
			ExpectedStatus:     400,
			ExpectedContent:    []string{" | " + want},
			NotExpectedContent: []string{"<script>alert(1)", "| Claviger</title>"},
			ExpectedEvents:     map[string]int{"*": 0},
		}).Test(t)
	}
}

// fork-local: the passkey reset page is the one a normal user can open, it
// carries no inline script, and its script knows the WebAuthn ceremony.
func TestAccountPagePasskeyResetScript(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	fixPasskeyResetSecret(t, app)

	user, _ := app.FindAuthRecordByEmail("users", "test@example.com")
	token, _ := user.NewPasskeyResetToken()

	(&tests.ApiScenario{
		Name:   "page",
		Method: http.MethodGet,
		BeforeTestFunc: func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) {
			fixPasskeyResetSecret(t, app)
		},
		URL:             "/auth/confirm-passkey-reset/" + token,
		ExpectedContent: []string{`<script type="module" src="/api/account-pages.js`},
		AfterTestFunc: func(t testing.TB, app *tests.TestApp, res *http.Response) {
			b, _ := io.ReadAll(res.Body)
			html := string(b)

			// every script tag is the page script (src) or the JSON data block, never inline code
			tags := regexp.MustCompile(`<script\b[^>]*>`).FindAllString(html, -1)
			if len(tags) != 2 {
				t.Fatalf("expected the data block and the page script, got %q", tags)
			}
			for _, tag := range tags {
				if !strings.Contains(tag, ` src="/api/account-pages.js`) && !strings.Contains(tag, `type="application/json"`) {
					t.Fatalf("inline script: %s", tag)
				}
			}
			if regexp.MustCompile(`(?i)\son[a-z]+\s*=|javascript:|<style`).MatchString(html) {
				t.Fatal("inline handler, javascript: URL or inline style")
			}
			if strings.ContainsAny(html, "\u2014\u2013") || strings.Contains(html, "&mdash;") {
				t.Fatal("dash character in the copy")
			}
		},
		ExpectedStatus: 200,
		ExpectedEvents: map[string]int{"*": 0},
	}).Test(t)

	(&tests.ApiScenario{
		Name: "script", Method: http.MethodGet, URL: "/api/account-pages.js",
		ExpectedStatus: 200,
		ExpectedContent: []string{"/confirm-passkey-reset/", `base + "begin"`, `base + "finish"`, "navigator.credentials.create", "totpCode",
			`await import("/api/passkeys-client.js?v=`, `"unsupported-domain"`, "js.passkeys.unsupportedDomain"},
		ExpectedEvents: map[string]int{"*": 0},
	}).Test(t)
}

// fork-local: the sign-in link after a passkey reset names the collection, or
// /passkeys would default to `users` and refuse a collection without WebAuthn.
func TestAccountPagePasskeyResetSignInLinkNamesTheCollection(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"fedhome_users", "Users_2"} {
		app, _ := tests.NewTestApp()

		col, err := app.FindCollectionByNameOrId("users")
		if err != nil {
			t.Fatal(err)
		}

		col.Name = name

		for i, idx := range col.Indexes {
			col.Indexes[i] = strings.ReplaceAll(idx, "users", name)
		}

		col.PasskeyResetToken.Secret = "fixed-passkey-reset-secret-for-tests-0123456789"

		if err := app.Save(col); err != nil {
			app.Cleanup()
			t.Fatal(err)
		}

		rec, err := app.FindAuthRecordByEmail(name, "test@example.com")
		if err != nil {
			app.Cleanup()
			t.Fatal(err)
		}

		token, err := rec.NewPasskeyResetToken()
		if err != nil {
			app.Cleanup()
			t.Fatal(err)
		}

		want := `href="/passkeys?collection=` + name + `"`

		(&tests.ApiScenario{
			Name:            name,
			Method:          http.MethodGet,
			URL:             "/auth/confirm-passkey-reset/" + token,
			TestAppFactory:  func(testing.TB) *tests.TestApp { return app },
			ExpectedStatus:  200,
			ExpectedContent: []string{want},
			ExpectedEvents:  map[string]int{"*": 0},
		}).Test(t)
	}
}

// fixPasskeyResetSecret gives users a known passkey reset secret, so a token
// minted on one test app verifies on the fresh app a scenario runs against
// (the fixture generates the secret at random each time).
func fixPasskeyResetSecret(t testing.TB, app core.App) {
	t.Helper()

	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	col.PasskeyResetToken.Secret = "fixed-passkey-reset-secret-for-tests-0123456789"
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}
}

// The refused-domain help says that password and email-code sign-in keep working
// only when the collection offers one of them.
func TestAccountPagePasskeyResetOtherWaysSentenceFollowsTheCollection(t *testing.T) {
	t.Parallel()

	// the catalog is also in the page (i18n block), so the paragraph itself is matched
	const lead = `<p class="sub">Open this link in Chrome, Edge or Safari to create your passkey.`
	const sentence = " Signing in with your password or an email code keeps working in this browser.</p>"

	for name, c := range map[string]struct {
		password, otp, mfa bool
		want               bool
	}{
		"password":              {true, false, false, true},
		"email code":            {false, true, false, true},
		"passkey only":          {false, false, false, false},
		"mfa password only":     {true, false, true, false},
		"mfa email code only":   {false, true, true, false},
		"mfa password and code": {true, true, true, true},
	} {
		app, _ := tests.NewTestApp()

		col, err := app.FindCollectionByNameOrId("users")
		if err != nil {
			app.Cleanup()
			t.Fatal(err)
		}

		col.MFA.Enabled = c.mfa
		col.PasswordAuth.Enabled = c.password
		col.OTP.Enabled = c.otp
		col.PasskeyResetToken.Secret = "fixed-passkey-reset-secret-for-tests-0123456789"

		if err := app.Save(col); err != nil {
			app.Cleanup()
			t.Fatalf("%s: %v", name, err)
		}

		rec, err := app.FindAuthRecordByEmail("users", "test@example.com")
		if err != nil {
			app.Cleanup()
			t.Fatal(err)
		}

		token, _ := rec.NewPasskeyResetToken()

		s := tests.ApiScenario{
			Name: name, Method: http.MethodGet, URL: "/auth/confirm-passkey-reset/" + token,
			TestAppFactory:  func(testing.TB) *tests.TestApp { return app },
			ExpectedStatus:  200,
			ExpectedContent: []string{`id="otherBrowser" hidden`, lead},
			ExpectedEvents:  map[string]int{"*": 0},
		}
		if c.want {
			s.ExpectedContent = append(s.ExpectedContent, lead+sentence)
		} else {
			s.ExpectedContent = append(s.ExpectedContent, lead+"</p>")
		}

		s.Test(t)
	}
}
