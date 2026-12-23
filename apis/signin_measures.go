package apis

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/subscriptions"
	"github.com/doodlemania2/claviger/tools/telemetry"
	"golang.org/x/oauth2"
)

// Fork-local: the claviger.signins and claviger.codes.sent counters
// (docs/telemetry.md).
//
// A handler marks its request once it holds a complete attempt, and the
// telemetry middleware counts the outcome when the request ends. A sign-in can
// span several requests; its signInStage says what each of them may count, so
// that an attempt counts once.

const (
	// signInRefHeader carries the reference of the authorize or device request
	// a hosted sign-in page works for. It is not trusted: it only selects an
	// entry of the configured list, so a forged value can misfile the caller's
	// own sign-in and nothing else.
	signInRefHeader = "X-Claviger-Sign-In"

	maxSignInRef = 200

	requestEventKeySignIn   = "__clavigerSignIn"
	requestEventKeyCodeSend = "__clavigerCodeSend"
	signInClientResolverKey = "__clavigerSignInClientResolver"
)

type signInStage int

const (
	// signInAttempt judges the person's credentials. Its success is the
	// sign-in, unless it is for a hosted page, which finishes it (signInFinish).
	signInAttempt signInStage = iota
	// signInStep is a request on the way there, such as the redirect to an
	// identity provider: only its failure ends the sign-in.
	signInStep
	// signInPrompt is a step that people also reach without an attempt that
	// could be judged: only a server fault counts.
	signInPrompt
	// signInFinish is the hosted page's last step. A refusal there means a
	// stale page: the credentials were already accepted.
	signInFinish
	// signInAccepted is a finish that found the person signed in, but not
	// allowed to use the client.
	signInAccepted
)

type signInMark struct {
	stage      signInStage
	collection *core.Collection // nil when the request does not tell
	ref        string           // instead of the header
}

// outcome reports whether the answer ends a sign-in, and how.
func (m *signInMark) outcome(status int) (counts, ok bool) {
	failed := status >= http.StatusBadRequest

	switch m.stage {
	case signInAccepted:
		return true, true
	case signInFinish:
		return !failed || status >= http.StatusInternalServerError, !failed
	case signInPrompt:
		return status >= http.StatusInternalServerError, false
	case signInStep:
		return failed && status != http.StatusTooManyRequests, false
	default:
		// a rate limit or lockout (429) never looked at the attempt
		return status != http.StatusTooManyRequests, !failed
	}
}

// SetSignInClientResolver registers the function that turns the reference of a
// hosted sign-in into its OAuth client id ("" when unknown).
func SetSignInClientResolver(app core.App, resolve func(ref string) string) {
	app.Store().Set(signInClientResolverKey, resolve)
}

func markSignIn(e *core.RequestEvent, m *signInMark) {
	if telemetry.Active() != nil {
		e.Set(requestEventKeySignIn, m)
	}
}

// beginSignIn marks the request as a person's attempt to sign in to the
// collection. Call it once the submitted data is complete and before it is judged.
func beginSignIn(e *core.RequestEvent, collection *core.Collection) {
	markSignIn(e, &signInMark{collection: collection})
}

// beginSignInPrompt marks the request that opens a passkey prompt.
func beginSignInPrompt(e *core.RequestEvent, collection *core.Collection) {
	markSignIn(e, &signInMark{stage: signInPrompt, collection: collection})
}

// BeginSignInFinish marks the last step of a hosted sign-in page.
func BeginSignInFinish(e *core.RequestEvent, ref string) {
	markSignIn(e, &signInMark{stage: signInFinish, ref: ref})
}

// SignInAccepted tells that the refusal of a [BeginSignInFinish] request is
// about the client: the sign-in itself worked.
func SignInAccepted(e *core.RequestEvent) {
	if m, _ := e.Get(requestEventKeySignIn).(*signInMark); m != nil {
		m.stage = signInAccepted
	}
}

// dropSignIn takes the mark back: the request turned out to be no attempt.
func dropSignIn(e *core.RequestEvent) {
	e.Set(requestEventKeySignIn, nil)
}

// recordSignIn counts the outcome of a marked request.
func recordSignIn(t *telemetry.Telemetry, e *core.RequestEvent, status int, err error) {
	mark, _ := e.Get(requestEventKeySignIn).(*signInMark)
	if mark == nil || errors.Is(err, ErrMFA) { // the second factor finishes the sign-in
		return
	}

	counts, ok := mark.outcome(status)
	if !counts || (!ok && e.Request.Context().Err() != nil) { // the client gave up
		return
	}

	app, hosted := signInApp(t, e, mark)
	if ok && hosted && mark.stage == signInAttempt {
		return // counted at the page's finish
	}

	t.RecordSignIn(app, ok)
}

// signInApp is the app of the OAuth client the sign-in is for (hosted), or of
// the collection when there is none. A client that is not listed is "other".
func signInApp(t *telemetry.Telemetry, e *core.RequestEvent, mark *signInMark) (app string, hosted bool) {
	ref := mark.ref
	if ref == "" {
		ref = e.Request.Header.Get(signInRefHeader)
	}
	if ref != "" && len(ref) <= maxSignInRef {
		if resolve, _ := e.App.Store().Get(signInClientResolverKey).(func(string) string); resolve != nil {
			if clientID := resolve(ref); clientID != "" {
				return t.SignInAppOfClient(clientID), true
			}
		}
	}
	if mark.collection == nil {
		return telemetry.SignInAppOther, false
	}
	return t.SignInAppOfCollection(mark.collection.Id, mark.collection.Name), false
}

// signInRefOf is the reference in the address of a hosted page.
func signInRefOf(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	if ref := u.Query().Get("authRequestID"); ref != "" {
		return ref
	}
	return u.Query().Get("ref") // the device pages
}

// ---- OAuth2 providers ----------------------------------------------------------------

// beginOAuth2SignIn is [beginSignIn] for a provider sign-in. With a signed-in
// account of the collection the request connects the provider to that account.
func beginOAuth2SignIn(e *core.RequestEvent, collection *core.Collection, signedIn *core.Record) {
	if signedIn == nil {
		beginSignIn(e, collection)
	}
}

// dropStaleOAuth2Code drops the mark when the provider says that the code is
// used or expired: a replayed page. Any other failure of the exchange (the
// provider is down, or refuses our credentials) stays an error.
func dropStaleOAuth2Code(e *core.RequestEvent, err error) {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && (re.ErrorCode == "invalid_grant" || re.ErrorCode == "bad_verification_code") { // the latter is GitHub's
		dropSignIn(e)
	}
}

// signInCancelled reports whether the error a provider redirected back with
// means that the person pressed Cancel.
func signInCancelled(providerError string) bool {
	return providerError == "access_denied" || strings.HasPrefix(providerError, "user_cancel")
}

// failOAuth2SameWindow marks an attempt that came back from the provider without a code.
func failOAuth2SameWindow(e *core.RequestEvent, f *oauth2SameWindowFlow) {
	if f.linkToken != "" || signInCancelled(f.errMsg) || telemetry.Active() == nil {
		return
	}
	col, _ := e.App.FindCachedCollectionByNameOrId(f.collection)
	markSignIn(e, &signInMark{stage: signInStep, collection: col, ref: signInRefOf(f.returnTo)})
}

// countOAuth2RedirectFailure is [failOAuth2SameWindow] for the pop-up flow,
// where the redirect does not tell the collection. client is nil when the
// realtime connection is on another replica.
func countOAuth2RedirectFailure(e *core.RequestEvent, client subscriptions.Client, data OAuth2RedirectData) {
	if (data.Error == "" && data.Code != "") || signInCancelled(data.Error) || e.Request.Context().Err() != nil {
		return
	}
	if client != nil && client.Get(RealtimeClientAuthKey) != nil {
		return // connecting the provider to the signed-in account
	}
	telemetry.Active().RecordSignIn(telemetry.SignInAppOther, false)
}

// ---- organization single sign-on -------------------------------------------------------

func ssoSignInCollection(e *core.RequestEvent) *core.Collection {
	col, _ := e.App.FindCachedCollectionByNameOrId(core.OrgUserCollectionName())
	return col
}

// beginSSOStart marks the redirect to an organization's identity provider.
func beginSSOStart(e *core.RequestEvent, returnTo string) {
	if telemetry.Active() != nil {
		markSignIn(e, &signInMark{stage: signInStep, collection: ssoSignInCollection(e), ref: signInRefOf(returnTo)})
	}
}

// beginSSOSignIn marks the exchange that ends an organization's sign-in.
func beginSSOSignIn(e *core.RequestEvent) {
	if telemetry.Active() != nil {
		beginSignIn(e, ssoSignInCollection(e))
	}
}

// ssoNoAttempt are the refusals of a stale or replayed page, or of a
// connection that is off.
func ssoNoAttempt(code string) bool {
	switch code {
	case "invalid_state", "expired", "invalid_code", "unknown_connection":
		return true
	}
	return false
}

// ssoSignInErr is [ssoErr] for the marked routes.
func ssoSignInErr(e *core.RequestEvent, err error) error {
	var se *sso.Error
	if errors.As(err, &se) && ssoNoAttempt(se.Code) {
		dropSignIn(e)
	}
	return ssoErr(e, err)
}

// recordSSOFailure counts a sign-in that ended at the identity provider's
// callback, which answers with a redirect. One that passes it is counted by the
// exchange of its code.
func recordSSOFailure(e *core.RequestEvent, res *sso.CallbackResult) {
	t := telemetry.Active()
	if t == nil || res.Err == nil || ssoNoAttempt(res.Err.Code) || e.Request.Context().Err() != nil {
		return
	}
	if res.Err.Code == "provider_error" && signInCancelled(e.Request.FormValue("error")) {
		return
	}

	app, _ := signInApp(t, e, &signInMark{collection: ssoSignInCollection(e), ref: signInRefOf(res.ReturnTo)})
	t.RecordSignIn(app, false)
}

// ---- sign-in codes -----------------------------------------------------------------------

// beginCodeSend marks a complete request for a sign-in code. While the mark is
// there, a server fault counts as a code that was not sent.
func beginCodeSend(e *core.RequestEvent) {
	if telemetry.Active() != nil {
		e.Set(requestEventKeyCodeSend, true)
	}
}

// codeQueued ends the mark: from here on the send itself is counted.
func codeQueued(e *core.RequestEvent) { e.Set(requestEventKeyCodeSend, nil) }

// codeNotStored counts a code that could not be stored, whatever the status of
// the answer, and returns err.
func codeNotStored(e *core.RequestEvent, err error) error {
	codeQueued(e)
	if e.Request.Context().Err() == nil {
		telemetry.Active().RecordCodeSent(false)
	}
	return err
}

// recordCodeFault counts a marked request that a server fault ended.
func recordCodeFault(t *telemetry.Telemetry, e *core.RequestEvent, status int) {
	if e.Get(requestEventKeyCodeSend) != nil && status >= http.StatusInternalServerError && e.Request.Context().Err() == nil {
		t.RecordCodeSent(false)
	}
}

// countCodeSent counts a sign-in code by the outcome of its send, which it returns.
func countCodeSent(err error) error {
	telemetry.Active().RecordCodeSent(err == nil)
	return err
}
