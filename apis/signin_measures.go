package apis

import (
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/dialect"
	"github.com/doodlemania2/claviger/tools/router"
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
	lostSignInsKey          = "__clavigerLostSignIns"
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
	signedIn   bool             // signInFinish: the request is authenticated
}

// outcome reports whether the answer ends a sign-in, and how. A refusal (4xx)
// means that sign-in works, so it is not counted: only a fault is an error.
func (m *signInMark) outcome(status int) (counts, ok bool) {
	if status < http.StatusBadRequest && m.stage != signInStep {
		return true, true
	}

	return m.broken || status >= http.StatusInternalServerError || m.lost(status), false
}

// lost reports whether the hosted page's last step refused a person who did
// sign in, because it lost the cookie or the session.
func (m *signInMark) lost(status int) bool {
	return m.stage == signInFinish && m.signedIn && (status == http.StatusUnauthorized || status == http.StatusForbidden)
}

const (
	maxLostSignIns = 10000
	lostSignInTTL  = 15 * time.Minute // longer than an authorize or device request lives
)

// lostSignIns are the hosted requests whose refused finish was counted, so that
// posting the same one again and again counts once.
type lostSignIns struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// first reports whether ref is new. When too many are kept, none is.
func (l *lostSignIns) first(ref string, now time.Time) bool {
	ref = strings.ToLower(strings.TrimSpace(ref)) // some databases compare ids that way

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, ok := l.seen[ref]; ok {
		return false
	}
	if len(l.seen) >= maxLostSignIns {
		maps.DeleteFunc(l.seen, func(_ string, at time.Time) bool { return now.Sub(at) > lostSignInTTL })
	}
	if len(l.seen) >= maxLostSignIns {
		return false
	}
	l.seen[ref] = now
	return true
}

func firstLostSignIn(app core.App, ref string) bool {
	l, _ := app.Store().GetOrSet(lostSignInsKey, func() any {
		return &lostSignIns{seen: map[string]time.Time{}}
	}).(*lostSignIns)
	return l != nil && l.first(ref, time.Now())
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
	markSignIn(e, &signInMark{stage: signInFinish, ref: ref, signedIn: e.Auth != nil})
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
	return err != nil && !errors.Is(err, sql.ErrNoRows) && !badInput(err) &&
		!errors.As(err, &apiErr) && !errors.As(err, &invalid) && !errors.As(err, &invalidValue)
}

// badInput reports whether the database refused a value of the request.
func badInput(err error) bool {
	var apiErr *router.ApiError
	if errors.As(err, &apiErr) {
		err, _ = apiErr.RawData().(error)
	}
	return dialect.IsBadInput(err)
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
	if !counts || (!ok && !errorCounts(e, mark, status, err)) {
		return
	}

	app, hosted := signInApp(t, e, mark)
	if ok && hosted && mark.stage == signInAttempt {
		return // counted at the page's finish
	}

	t.RecordSignIn(app, ok)
}

// errorCounts leaves out the failures that are the client's: it gave up, sent
// nonsense, or repeats a finish that was counted.
func errorCounts(e *core.RequestEvent, mark *signInMark, status int, err error) bool {
	if e.Request.Context().Err() != nil || badInput(err) {
		return false
	}
	return !mark.lost(status) || firstLostSignIn(e.App, mark.ref)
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

// maxOAuth2Input is more than any provider's code and address need. Somebody who
// sends more can make a healthy provider drop the connection.
const maxOAuth2Input = 8192

// oauth2Fault notes a failed call to a provider when the failure proves a fault.
// It returns err.
func oauth2Fault(e *core.RequestEvent, form *recordOAuth2LoginForm, err error) error {
	if len(form.Code)+len(form.CodeVerifier)+len(form.RedirectURL) <= maxOAuth2Input && oauth2ProviderBroken(err) {
		breakSignIn(e)
	}
	return err
}

// oauth2ProviderBroken reports whether a call to a provider failed for a reason
// that a made-up code cannot cause: the provider is unreachable, fails itself or
// refuses our credentials.
func oauth2ProviderBroken(err error) bool {
	var unreachable *url.Error
	if errors.As(err, &unreachable) {
		return true
	}
	var refused *oauth2.RetrieveError
	if !errors.As(err, &refused) {
		return false
	}
	return refused.ErrorCode == "invalid_client" || refused.ErrorCode == "unauthorized_client" ||
		(refused.Response != nil && refused.Response.StatusCode >= http.StatusInternalServerError)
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
	if t == nil || res.Err == nil || !res.Err.IsFault() || e.Request.Context().Err() != nil {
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
