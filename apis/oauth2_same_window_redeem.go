package apis

import (
	"strings"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// oauth2SameWindowRedeem takes the attempt of a state once, whatever the
// outcome, and checks that this browser started it and came back from the
// provider, and that it was made for purpose ("" is an ordinary sign-in). An
// attempt made for one purpose can never be redeemed for another. On a failure
// the second value says why: "invalid", "other_browser" or "provider".
func oauth2SameWindowRedeem(e *core.RequestEvent, state, purpose string) (*oauth2SameWindowFlow, string) {
	if !strings.HasPrefix(state, oauth2SameWindowStatePrefix) || len(state) > 100 {
		return nil, "invalid"
	}

	f := oauth2SameWindowFlows(e.App).take(state)

	bind := oauth2SameWindowTakeCookie(e, "b", state)
	ticket := oauth2SameWindowTakeCookie(e, "t", state)

	if f == nil || f.purpose != purpose || time.Now().After(f.expires) || !f.answered {
		return nil, "invalid"
	}

	if !oauth2SameWindowSameBrowser(e, f, bind, ticket) {
		return nil, "other_browser"
	}

	if f.errMsg != "" || f.code == "" {
		return nil, "provider"
	}

	return f, ""
}

// oauth2SameWindowTakeCookie reads and clears a cookie of the attempt.
func oauth2SameWindowTakeCookie(e *core.RequestEvent, kind, state string) string {
	v := oauth2SameWindowCookieValue(e, kind, state)
	if v != "" {
		oauth2SameWindowSetCookie(e, kind, state, "", -1)
	}

	return v
}

// oauth2SameWindowSameBrowser: the browser that started the attempt (cookie)
// and came back from the provider (ticket).
func oauth2SameWindowSameBrowser(e *core.RequestEvent, f *oauth2SameWindowFlow, bind, ticket string) bool {
	if !oauth2SameWindowSameHash(f.bindHash, bind) {
		return false
	}

	if ticket == "" {
		// the starting browser, but its ticket cookie did not arrive: a browser
		// that drops a cookie set on the provider's answer would fail here every
		// time, so say so distinctly
		e.App.Logger().Warn("OAuth2 same-window finish without the ticket cookie", "reason", "ticket_cookie_missing",
			"provider", f.provider, "userIP", e.RealIP(), "userAgent", e.Request.UserAgent())
	}

	return oauth2SameWindowSameHash(f.ticketHash, ticket)
}

var oauth2SameWindowMessages = map[string]string{
	"invalid":       "The sign-in is no longer valid. Start again.",
	"other_browser": "The sign-in was started in another browser.",
	"provider":      "The provider did not complete the sign-in.",
}
