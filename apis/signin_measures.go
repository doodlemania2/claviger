package apis

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/telemetry"
)

// Fork-local: the claviger.signins and claviger.codes.sent counters
// (docs/telemetry.md).
//
// A sign-in is counted in one place, at the end of the request that answers a
// sign-in endpoint: the handler marks the request once it holds a complete
// attempt (beginSignIn) and the telemetry middleware counts the outcome. The
// hosted pages sign in through those same endpoints, so what follows there
// (/oidc/login/finish, consent, the code exchange, silent single sign-on)
// must not count again.

const (
	// signInRefHeader carries the reference of the authorize or device request
	// a hosted sign-in page works for. It only selects an entry of the
	// configured list, so a forged value can do no more than misfile a count.
	signInRefHeader = "X-Claviger-Sign-In"

	maxSignInRef = 200

	requestEventKeySignIn    = "__clavigerSignIn"
	signInClientResolverKey  = "__clavigerSignInClientResolver"
	ssoErrorProviderCanceled = "access_denied"
)

// SetSignInClientResolver registers the function that turns the reference of a
// hosted sign-in into its OAuth client id ("" when unknown).
func SetSignInClientResolver(app core.App, resolve func(ref string) string) {
	app.Store().Set(signInClientResolverKey, resolve)
}

// beginSignIn marks the request as a person's attempt to sign in to the
// collection. Call it once the submitted data is complete and before it is judged.
func beginSignIn(e *core.RequestEvent, collection *core.Collection) {
	if telemetry.Active() != nil {
		e.Set(requestEventKeySignIn, collection)
	}
}

// beginOAuth2SignIn is [beginSignIn] for a provider sign-in. With a signed-in
// account of the collection the request connects the provider to that account.
func beginOAuth2SignIn(e *core.RequestEvent, collection *core.Collection, signedIn *core.Record) {
	if signedIn == nil {
		beginSignIn(e, collection)
	}
}

// beginSSOSignIn is [beginSignIn] for an organization's identity provider.
func beginSSOSignIn(e *core.RequestEvent) {
	if telemetry.Active() == nil {
		return
	}
	if col, err := e.App.FindCachedCollectionByNameOrId(core.OrgUserCollectionName()); err == nil {
		beginSignIn(e, col)
	}
}

// recordSignIn counts the outcome of a marked request.
func recordSignIn(t *telemetry.Telemetry, e *core.RequestEvent, status int, err error) {
	collection, _ := e.Get(requestEventKeySignIn).(*core.Collection)
	if collection == nil || errors.Is(err, ErrMFA) { // the second factor finishes the sign-in
		return
	}

	ok := err == nil && status < http.StatusBadRequest
	if !ok && (!signInRefused(status) || e.Request.Context().Err() != nil) {
		return
	}

	t.RecordSignIn(signInApp(t, e, e.Request.Header.Get(signInRefHeader), collection), ok)
}

// signInRefused reports whether the status says that the attempt itself was
// refused. The rest is not the person's failure: a server or upstream fault
// (5xx), or a rate limit or lockout that never looked at the attempt (429).
func signInRefused(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// signInApp is the app of the OAuth client the sign-in is for, or of the
// collection when there is none. A client that is not listed is "other".
func signInApp(t *telemetry.Telemetry, e *core.RequestEvent, ref string, collection *core.Collection) string {
	if ref != "" && len(ref) <= maxSignInRef {
		if resolve, _ := e.App.Store().Get(signInClientResolverKey).(func(string) string); resolve != nil {
			if clientID := resolve(ref); clientID != "" {
				return t.SignInAppOfClient(clientID)
			}
		}
	}
	return t.SignInAppOfCollection(collection.Id, collection.Name)
}

// recordSSORefusal counts a sign-in that ended at the identity provider's
// callback. One that passes it is counted by the exchange of its code.
func recordSSORefusal(e *core.RequestEvent, res *sso.CallbackResult) {
	t := telemetry.Active()
	// no ReturnTo: the callback matches no sign-in that was started here
	if t == nil || res.Err == nil || res.ReturnTo == "" || !signInRefused(res.Err.Status) ||
		e.Request.FormValue("error") == ssoErrorProviderCanceled {
		return
	}

	collection, err := e.App.FindCachedCollectionByNameOrId(core.OrgUserCollectionName())
	if err != nil {
		return
	}

	ref := ""
	if u, err := url.Parse(res.ReturnTo); err == nil {
		if ref = u.Query().Get("authRequestID"); ref == "" {
			ref = u.Query().Get("ref") // the device pages
		}
	}

	t.RecordSignIn(signInApp(t, e, ref, collection), false)
}

// countCodeSent counts a sign-in code by the outcome of its send, which it returns.
func countCodeSent(err error) error {
	telemetry.Active().RecordCodeSent(err == nil)
	return err
}
