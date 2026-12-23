package apis

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/router"
	"github.com/doodlemania2/claviger/tools/subscriptions"
	"github.com/doodlemania2/claviger/tools/telemetry"
	"github.com/go-webauthn/webauthn/webauthn"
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
	// identity provider or the opening of a passkey prompt: only its failure
	// ends the sign-in.
	signInStep
	// signInFinish is the hosted page's last step, after the credentials were
	// accepted.
	signInFinish
)

type signInMark struct {
	stage      signInStage
	collection *core.Collection // nil when the request does not tell
	ref        string           // instead of the header
	broken     bool             // a fault that the status of the answer does not show
	signedIn   bool             // signInFinish: the page sent the token of a sign-in
}

// outcome reports whether the answer ends a sign-in, and how. A refusal (4xx)
// means that sign-in works, so it is not counted: only a fault is an error.
func (m *signInMark) outcome(status int) (counts, ok bool) {
	if status < http.StatusBadRequest && m.stage != signInStep {
		return true, true
	}

	if m.stage == signInFinish && m.signedIn && (status == http.StatusUnauthorized || status == http.StatusForbidden) {
		return true, false // the person did sign in, and we lost them
	}

	return m.broken || status >= http.StatusInternalServerError, false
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
	markSignIn(e, &signInMark{stage: signInStep, collection: collection})
}

// BeginSignInFinish marks the last step of a hosted sign-in page.
func BeginSignInFinish(e *core.RequestEvent, ref string) {
	markSignIn(e, &signInMark{stage: signInFinish, ref: ref, signedIn: e.Request.Header.Get("Authorization") != ""})
}

// DropSignIn takes the mark back: the request ends no sign-in that has yet to
// be counted.
func DropSignIn(e *core.RequestEvent) {
	e.Set(requestEventKeySignIn, nil)
}

// signInFault notes that err, which the answer hides behind a generic refusal,
// is a fault and not a verdict on the credentials. It returns err.
func signInFault(e *core.RequestEvent, err error) error {
	if telemetry.Active() != nil && isSignInFault(err) {
		breakSignIn(e)
	}
	return err
}

func breakSignIn(e *core.RequestEvent) {
	if m, _ := e.Get(requestEventKeySignIn).(*signInMark); m != nil {
		m.broken = true
	}
}

// isSignInFault tells a fault from a verdict: nothing found, invalid data, or
// an [router.ApiError], whose status speaks for itself.
func isSignInFault(err error) bool {
	var apiErr *router.ApiError
	var invalid validation.Errors
	var invalidValue validation.Error
	return err != nil && !errors.Is(err, sql.ErrNoRows) &&
		!errors.As(err, &apiErr) && !errors.As(err, &invalid) && !errors.As(err, &invalidValue)
}

// signInLookup passes on the account found for an identity and notes a lookup
// that failed: signInLookup(e)(resolveAuthRecordByIdentity(...)).
func signInLookup(e *core.RequestEvent) func(*core.Record, error) *core.Record {
	return func(record *core.Record, err error) *core.Record {
		_ = signInFault(e, err)
		return record
	}
}

// signInCredentials is [signInLookup] for the passkeys of an account.
func signInCredentials(e *core.RequestEvent) func([]webauthn.Credential, int, error) []webauthn.Credential {
	return func(credentials []webauthn.Credential, _ int, err error) []webauthn.Credential {
		_ = signInFault(e, err)
		return credentials
	}
}

// recordSignIn counts the outcome of a marked request.
func recordSignIn(t *telemetry.Telemetry, e *core.RequestEvent, status int, err error) {
	mark, _ := e.Get(requestEventKeySignIn).(*signInMark)
	if mark == nil || errors.Is(err, ErrMFA) { // the second factor finishes the sign-in
		return
	}

	_ = signInFault(e, err) // a plain error is answered with 400, but nobody decided to refuse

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

// oauth2ExchangeFault notes a failed exchange of a provider's code, unless the
// code is the reason (used, expired or made up). It returns err.
func oauth2ExchangeFault(e *core.RequestEvent, err error) error {
	if !staleOAuth2Code(err) {
		breakSignIn(e)
	}
	return err
}

// staleOAuth2Code reports whether the provider refused the code itself.
// "invalid_grant" also stands for a redirect address that does not match, which
// is our configuration: only the description can tell, and a description that
// lists every possible cause (the text of RFC 6749) is taken as a stale code.
func staleOAuth2Code(err error) bool {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return false
	}
	switch re.ErrorCode {
	case "bad_verification_code": // GitHub's
		return true
	case "invalid_grant":
		text := strings.ToLower(re.ErrorDescription)
		return containsAny(text, "expired", "revoked", "redeemed", "already") ||
			!containsAny(text, "redirect", "reply address", "reply url")
	}
	return false
}

func containsAny(text string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
}

// signInCancelled reports whether the error a provider redirected back with
// means that the person pressed Cancel.
func signInCancelled(providerError string) bool {
	return providerError == "access_denied" || strings.HasPrefix(providerError, "user_cancel")
}

// failOAuth2SameWindow marks an attempt that came back from the provider without
// a code, or to a browser that lost its cookies.
func failOAuth2SameWindow(e *core.RequestEvent, f *oauth2SameWindowFlow) {
	if f.linkToken != "" || signInCancelled(f.errMsg) || telemetry.Active() == nil {
		return
	}
	col, _ := e.App.FindCachedCollectionByNameOrId(f.collection)
	markSignIn(e, &signInMark{stage: signInStep, collection: col, ref: signInRefOf(f.returnTo), broken: true})
}

// countOAuth2RedirectFailure is [failOAuth2SameWindow] for the pop-up flow,
// where the redirect does not tell the collection. client is the connection
// that waits for the answer: without one nobody is signing in.
func countOAuth2RedirectFailure(ctx context.Context, client subscriptions.Client, data OAuth2RedirectData) {
	if (data.Error == "" && data.Code != "") || signInCancelled(data.Error) || ctx.Err() != nil {
		return
	}
	if client.Get(RealtimeClientAuthKey) != nil {
		return // connecting the provider to the signed-in account
	}
	telemetry.Active().RecordSignIn(telemetry.SignInAppOther, false)
}

// countForwardedOAuth2Failure is [countOAuth2RedirectFailure] on the replica
// that holds the connection.
func countForwardedOAuth2Failure(client subscriptions.Client, encoded []byte) {
	var data OAuth2RedirectData
	if telemetry.Active() != nil && json.Unmarshal(encoded, &data) == nil {
		countOAuth2RedirectFailure(context.Background(), client, data)
	}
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

// ssoRefused are the correct refusals: a stale or replayed page, a connection
// that is off, or a person the connection does not admit.
func ssoRefused(code string) bool {
	switch code {
	case "invalid_state", "expired", "invalid_code", "unknown_connection",
		"domain_not_verified", "no_account", "email_unverified", "org_unavailable":
		return true
	}
	return false
}

// ssoSignInErr is [ssoErr] for the marked routes. An error without a status of
// its own is a fault.
func ssoSignInErr(e *core.RequestEvent, err error) error {
	var se *sso.Error
	if _, isOrgErr := core.AsOrgError(err); !isOrgErr && !errors.As(err, &se) {
		_ = signInFault(e, err)
	}
	return ssoErr(e, err)
}

// recordSSOFailure counts a sign-in that ended at the identity provider's
// callback, which answers with a redirect. One that passes it is counted by the
// exchange of its code.
func recordSSOFailure(e *core.RequestEvent, res *sso.CallbackResult) {
	t := telemetry.Active()
	if t == nil || res.Err == nil || ssoRefused(res.Err.Code) || e.Request.Context().Err() != nil {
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
