package oidc

import (
	"net/http"
	"strings"

	"github.com/doodlemania2/claviger/core"
)

// gateEndSession runs endSessionGate for the end_session endpoint only. It
// reports true when the gate wrote the response; after (when set) is told the
// status of that response.
func (m *module) gateEndSession(e *core.RequestEvent, r *http.Request, after func(int)) (*http.Request, bool) {
	if strings.TrimSuffix(r.URL.Path, "/") != mountPath+"/end_session" {
		return r, false
	}

	r, handled := m.endSessionGate(e, r)
	if handled && after != nil {
		after(http.StatusOK)
	}

	return r, handled
}

// logoutConfirmed reports whether the POST carries the token of the one-time
// cookie the confirmation page set, and clears that cookie when it does.
func (m *module) logoutConfirmed(e *core.RequestEvent, r *http.Request) bool {
	c, err := r.Cookie(logoutConfirmCookie)
	if err != nil || c.Value == "" || !hashEqual(hashToken(c.Value), r.PostForm.Get("csrf")) {
		return false
	}

	http.SetCookie(e.Response, &http.Cookie{
		Name: logoutConfirmCookie, Path: mountPath, MaxAge: -1, HttpOnly: true,
		Secure: m.secureCookies(), SameSite: http.SameSiteStrictMode,
	})

	return true
}

// newEndSessionView builds the confirmation form: the token that proves the
// one-time cookie and the request parameters to pass on.
func newEndSessionView(r *http.Request, secret string) *endSessionView {
	view := &endSessionView{Action: mountPath + "/end_session", CSRF: hashToken(secret)}

	for _, k := range logoutCarry {
		if v := r.Form.Get(k); v != "" && len(v) <= 2048 {
			view.Fields = append(view.Fields, endSessionField{Name: k, Value: v})
		}
	}

	return view
}
