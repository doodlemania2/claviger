package oidc

// Fork-local (Claviger #155): "Create account" on the hosted sign-in page.
//
// The page offers it only when a guest could create a record of the client's
// auth collection (apis.GuestCanCreate). There is no sign-up endpoint of our
// own: the page script creates the account through the ordinary records API
// (POST /api/collections/{collection}/records), so the create rule, the field
// validation (password length and the rest), the hooks, the per-collection
// rate limit and the sign-up captcha all run exactly as they do for any other
// caller. It then signs in with the new password and finishes the authorize
// request through /oidc/login/finish, as the password form does.

import (
	"html/template"
	"strings"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
)

// signUpView is what the sign-in page needs to render the sign-up form.
type signUpView struct {
	Name        bool // the collection has a "name" field
	MinPassword int  // the collection's minimum password length (a hint; the server enforces it)
	Verify      bool // SMTP is on: the page asks for the verification email after creating the account
}

// signUpOf returns the sign-up form for the collection, or nil when a guest cannot create an account.
func (m *module) signUpOf(col *core.Collection) *signUpView {
	if !apis.GuestCanCreate(m.app, col) {
		return nil
	}

	v := &signUpView{Verify: m.app.Settings().SMTP.Enabled}

	if f, ok := col.Fields.GetByName("name").(*core.TextField); ok && f != nil && !f.Hidden {
		v.Name = true
	}

	if f, ok := col.Fields.GetByName(core.FieldNamePassword).(*core.PasswordField); ok && f != nil {
		v.MinPassword = f.Min
	}

	return v
}

func init() {
	// the link sits inside the password form, so it hides and shows with it
	template.Must(pageTemplate.New("signuprow").Parse(`{{if .SignUp}}
<p id="signupRow" hidden><button id="signupBtn" type="button" class="link">{{.Text.T "js.signup.link"}}</button></p>{{end}}`))
	template.Must(pageTemplate.New("signup").Parse(`{{if .SignUp}}<form id="signup" hidden data-verify="{{if .SignUp.Verify}}1{{end}}" data-minpw="{{.SignUp.MinPassword}}">
<p class="sub">{{.Text.T "js.signup.lead"}}</p>
{{if .SignUp.Name}}<label>{{.Text.T "js.signup.nameLabel"}}<input name="name" autocomplete="name" aria-describedby="status"></label>
{{end}}<label>{{.Text.T "js.signup.emailLabel"}}<input name="email" type="email" autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="email" required aria-describedby="status"></label>
<label>{{.Text.T "js.passwordLabel"}}<input name="password" type="password" autocomplete="new-password"{{if .SignUp.MinPassword}} minlength="{{.SignUp.MinPassword}}"{{end}} required aria-describedby="status"></label>
<label>{{.Text.T "js.signup.confirmLabel"}}<input name="passwordConfirm" type="password" autocomplete="new-password" required aria-describedby="status"></label>
<button type="submit">{{.Text.T "js.signup.submit"}}</button>
<button id="signupBack" type="button" class="secondary">{{.Text.T "js.signup.back"}}</button>
</form>
{{end}}`))
}

// loginCSP is the policy of the sign-in page. Like /passkeys, it opens the
// domains of the captcha provider (and only those) when a captcha is required
// for password or passkey sign-in, or for sign-up when the page offers it;
// otherwise it is exactly pagesCSP.
func loginCSP(cfg core.CaptchaConfig, signUp bool) string {
	needed := cfg.IsRequired(core.CaptchaActionLogin) || cfg.IsRequired(core.CaptchaActionPasskeyLogin) ||
		(signUp && cfg.IsRequired(core.CaptchaActionSignUp))
	if !needed {
		return pagesCSP
	}

	script, frame, connect, style := apis.CaptchaWidgetSources(cfg.Provider)
	if script == "" {
		return pagesCSP
	}

	csp := pagesCSP
	csp = strings.Replace(csp, "script-src 'self'", "script-src 'self'"+script, 1)
	csp = strings.Replace(csp, "style-src 'self'", "style-src 'self'"+style, 1)
	csp = strings.Replace(csp, "connect-src 'self'", "connect-src 'self'"+connect, 1)

	return strings.Replace(csp, "frame-ancestors 'none'", "frame-src"+frame+"; frame-ancestors 'none'", 1)
}

func (m *module) pageHeaders(e *core.RequestEvent, page string, b brand, signUp bool) {
	h := e.Response.Header()

	csp := pagesCSP
	if page == "login" {
		csp = loginCSP(m.app.Settings().Captcha, signUp)
	}

	h.Set("Content-Security-Policy", withLogoOrigin(csp, b.LogoURL))
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}
