package oidc

import (
	"context"
	"net/http"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
)

// Logout CSRF (L6). RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0)
// with an id_token_hint is proof the relying party holds a token the browser's
// session issued, so it signs that account out as before. A request without
// one carries nothing but the browser's ambient single sign-on cookie, which a
// cross-site top-level GET sends (SameSite=Lax); honouring it would let any page
// sign the user out everywhere and revoke the tokens of every relying party. The
// RP-Initiated Logout spec says the OP SHOULD ask the user in that case, so such
// a request now renders a confirmation page, and only the form it posts ends the
// sessions.
//
// The form carries a token that is the hash of a one-time cookie set with the
// page (SameSite=Strict, so a cross-site POST never has it, and HttpOnly). A
// page that reads the form body (a permissive CORS answer) still cannot set the
// Strict cookie.

const (
	logoutConfirmCookie = "claviger_oidc_logout"
	logoutConfirmMaxAge = 10 * 60
)

// logoutCarry are the request parameters the confirmation form passes on to the
// library on the confirmed POST.
var logoutCarry = []string{"post_logout_redirect_uri", "state", "client_id", "ui_locales", "logout_hint"}

type endSessionField struct{ Name, Value string }

type endSessionView struct {
	Action string
	CSRF   string
	Fields []endSessionField
}

// endSessionGate stops a hint-less end_session request that still has a single
// sign-on cookie to revoke. It reports true when it wrote the response. A
// confirmed POST is passed on with the confirmation recorded in the context.
func (m *module) endSessionGate(e *core.RequestEvent, r *http.Request) (*http.Request, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return r, false
	}

	if err := r.ParseForm(); err != nil || r.Form.Get("id_token_hint") != "" || ssoCookieValue(r) == "" {
		return r, false // the library decides; with no cookie there is nothing to revoke
	}

	if r.Method == http.MethodPost {
		if c, err := r.Cookie(logoutConfirmCookie); err == nil && c.Value != "" &&
			hashEqual(hashToken(c.Value), r.PostForm.Get("csrf")) {
			http.SetCookie(e.Response, &http.Cookie{
				Name: logoutConfirmCookie, Path: mountPath, MaxAge: -1, HttpOnly: true,
				Secure: m.secureCookies(), SameSite: http.SameSiteStrictMode,
			})

			return r.WithContext(context.WithValue(r.Context(), ctxKeyLogoutConfirmed, true)), false
		}
	}

	secret := randomToken(24)

	http.SetCookie(e.Response, &http.Cookie{
		Name: logoutConfirmCookie, Value: secret, Path: mountPath, MaxAge: logoutConfirmMaxAge, HttpOnly: true,
		Secure: m.secureCookies(), SameSite: http.SameSiteStrictMode,
	})

	view := &endSessionView{Action: mountPath + "/end_session", CSRF: hashToken(secret)}

	for _, k := range logoutCarry {
		if v := r.Form.Get(k); v != "" && len(v) <= 2048 {
			view.Fields = append(view.Fields, endSessionField{Name: k, Value: v})
		}
	}

	text := apis.NewPageText(e, "")
	title := text.T("oidc.chooser.signOut")

	_ = m.render(e, http.StatusOK, pageData{Title: title, Heading: title, Page: "endsession", EndSession: view, Text: text})

	return r, true
}
