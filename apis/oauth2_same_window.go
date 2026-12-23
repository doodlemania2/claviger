package apis

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local (#186): "Continue with Apple / Microsoft" on the hosted sign-in
// pages, in the same window.
//
// Upstream's flow (and the JS SDK's) opens the provider in a pop-up and waits
// for the code on a realtime connection, which /api/oauth2-redirect writes to.
// A native app that signs in through the system auth session (iOS
// ASWebAuthenticationSession, Android Custom Tabs) has one window: closing the
// pop-up reloads the sign-in page there, and the code exchange is cancelled.
// So the hosted pages use an ordinary redirect instead:
//
//  1. start: the page registers the attempt (collection, provider, PKCE
//     verifier, which hosted page to come back to, and the account token when
//     it is connecting a provider to a signed-in account). The server keeps it
//     under a random state with the prefix below and binds it to this browser
//     with an HttpOnly cookie named after the state (only its hash is kept).
//  2. The browser goes to the provider with that state. /api/oauth2-redirect
//     sees the prefix, stores the provider's answer on the attempt with the
//     hash of a fresh one-time ticket, gives the ticket to the browser that
//     came back as a second HttpOnly cookie, and sends it back to the page
//     (303) with only "#oauth2=<state>" in the fragment.
//  3. finish: the page posts the state; with both cookies (the starting
//     browser's binding and the returning browser's ticket) it gets the code
//     and verifier once (the attempt is deleted on the first try), and
//     exchanges them at auth-with-oauth2 as before.
//
// The answer only counts in the browser that both started the attempt and
// came back from the provider. Someone who starts an attempt and gets another
// person to sign in at the provider with its state has the binding but never
// the ticket: it is a cookie in that person's browser, never in a URL, so it
// cannot be carried on by a redirect either. The code is never in the URL of
// a page (a provider that answers with a query string puts it in the
// /api/oauth2-redirect request, as upstream does).
//
// Attempts are held in memory: start, the provider's answer and finish must
// reach the same server process. With several replicas
// (CLAVIGER_MULTI_REPLICA) that needs sticky routing, or the person is asked
// to start again.

const (
	oauth2SameWindowStatePrefix = "clvsw_"
	oauth2SameWindowPath        = "/api/oauth2-same-window"
	oauth2SameWindowStoreKey    = "@clvOAuth2SameWindow"

	// before the provider answers, and after it (the page has to come back and
	// redeem the answer)
	oauth2SameWindowLifetime      = 10 * time.Minute
	oauth2SameWindowAnswerTTL     = 2 * time.Minute
	oauth2SameWindowMaxFlows      = 10000
	oauth2SameWindowMaxFlowsPerIP = 20

	// an attempt this young is never evicted to make room (someone at the
	// provider right now keeps their attempt)
	oauth2SameWindowMinAgeToEvict = time.Minute
)

// the hosted pages that run login.js; an attempt can only come back to one of them
var oauth2SameWindowReturnPaths = map[string]bool{
	"/oidc/login":         true,
	"/oidc/device/verify": true,
}

type oauth2SameWindowFlow struct {
	bindHash     string
	ip           string
	collection   string
	provider     string
	codeVerifier string
	returnTo     string
	linkToken    string
	created      time.Time
	expires      time.Time

	// set by /api/oauth2-redirect
	answered   bool
	ticketHash string
	code       string
	errMsg     string

	fresh *oauth2FreshAttempt // a new sign-in is demanded; see oauth2_fresh_demand.go
}

type oauth2SameWindowStore struct {
	mu    sync.Mutex
	flows map[string]*oauth2SameWindowFlow
}

func oauth2SameWindowFlows(app core.App) *oauth2SameWindowStore {
	return app.Store().GetOrSet(oauth2SameWindowStoreKey, func() any {
		return &oauth2SameWindowStore{flows: map[string]*oauth2SameWindowFlow{}}
	}).(*oauth2SameWindowStore)
}

// put stores a new attempt. It drops expired ones first. When this IP already
// has its share of live attempts, its oldest one that has no answer yet and is
// at least a minute old makes room (abandoned attempts, or a shared IP, must
// not lock anyone out for long, and nobody can knock out an attempt that is in
// progress); otherwise it refuses, as it does when the whole store is full.
func (s *oauth2SameWindowStore) put(state string, f *oauth2SameWindowFlow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	perIP := 0
	oldest := ""
	for k, v := range s.flows {
		if now.After(v.expires) {
			delete(s.flows, k)
			continue
		}
		if v.ip == f.ip {
			perIP++
			if !v.answered && now.Sub(v.created) >= oauth2SameWindowMinAgeToEvict &&
				(oldest == "" || v.created.Before(s.flows[oldest].created)) {
				oldest = k
			}
		}
	}

	if perIP >= oauth2SameWindowMaxFlowsPerIP {
		if oldest == "" {
			return false
		}
		delete(s.flows, oldest)
	}

	if len(s.flows) >= oauth2SameWindowMaxFlows {
		return false
	}

	s.flows[state] = f

	return true
}

type oauth2SameWindowAnswer int

const (
	oauth2SameWindowUnknown oauth2SameWindowAnswer = iota
	oauth2SameWindowStale                          // known, but expired or already answered
	oauth2SameWindowRecorded
)

// answer records the provider's answer, once, on a live attempt, with the hash
// of the ticket that only the answering browser gets.
func (s *oauth2SameWindowStore) answer(state, code, errMsg, ticketHash string) (string, oauth2SameWindowAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f := s.flows[state]
	if f == nil {
		return "", oauth2SameWindowUnknown
	}

	if f.answered || time.Now().After(f.expires) {
		delete(s.flows, state)
		return f.returnTo, oauth2SameWindowStale
	}

	f.answered = true
	f.ticketHash = ticketHash
	f.code = code
	f.errMsg = errMsg
	f.expires = time.Now().Add(oauth2SameWindowAnswerTTL)

	return f.returnTo, oauth2SameWindowRecorded
}

// take removes and returns an attempt (used once, whatever the caller decides).
func (s *oauth2SameWindowStore) take(state string) *oauth2SameWindowFlow {
	s.mu.Lock()
	defer s.mu.Unlock()

	f := s.flows[state]
	delete(s.flows, state)

	return f
}

func oauth2SameWindowHash(v string) string {
	sum := sha256.Sum256([]byte(v))

	return hex.EncodeToString(sum[:])
}

func oauth2SameWindowSameHash(stored, value string) bool {
	return stored != "" && value != "" &&
		subtle.ConstantTimeCompare([]byte(stored), []byte(oauth2SameWindowHash(value))) == 1
}

func bindOAuth2SameWindow(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Func: func(se *core.ServeEvent) error {
			se.Router.POST(oauth2SameWindowPath+"/start", oauth2SameWindowStart)
			se.Router.POST(oauth2SameWindowPath+"/finish", oauth2SameWindowFinish)

			return se.Next()
		},
	})
}

func oauth2SameWindowSecure(e *core.RequestEvent) bool {
	return e.Request.TLS != nil || strings.HasPrefix(e.App.Settings().Meta.AppURL, "https://")
}

// oauth2SameWindowCookie is the binding cookie of one attempt. One cookie per
// attempt, so two tabs (or a start forced from another site) cannot replace
// each other's binding. Over https it is a __Host- cookie (Secure, Path=/, no
// Domain), so a sibling subdomain cannot plant one.
//
// kind is "b" for the binding set by start, "t" for the ticket set by the
// redirect.
func oauth2SameWindowCookie(e *core.RequestEvent, kind, state string) (name, path string) {
	suffix := oauth2SameWindowHash(state)[:16]
	if oauth2SameWindowSecure(e) {
		return "__Host-claviger_oauth2" + kind + "_" + suffix, "/"
	}

	return "claviger_oauth2" + kind + "_" + suffix, oauth2SameWindowPath
}

func oauth2SameWindowCookieValue(e *core.RequestEvent, kind, state string) string {
	name, _ := oauth2SameWindowCookie(e, kind, state)
	if c, err := e.Request.Cookie(name); err == nil {
		return c.Value
	}

	return ""
}

func oauth2SameWindowSetCookie(e *core.RequestEvent, kind, state, value string, maxAge int) {
	name, path := oauth2SameWindowCookie(e, kind, state)
	e.SetCookie(&http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   oauth2SameWindowSecure(e),
	})
}

// a same-origin JSON request only: a cross-site form cannot start or finish an
// attempt, and neither can another site's script (CORS allows any origin
// without credentials, which would still spend this IP's share of attempts)
func oauth2SameWindowJSON(e *core.RequestEvent) bool {
	if site := e.Request.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}

	mt, _, err := mime.ParseMediaType(e.Request.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

// oauth2SameWindowReturnTo accepts only a hosted page that runs login.js
// ("/oidc/login?..." or "/oidc/device/verify?..."), written plainly. Percent
// escapes are refused outright (no dot-segment tricks); the pages' own query
// values (request ids, refs) are base64url and never need one. If one ever
// does, allow it here deliberately.
func oauth2SameWindowReturnTo(raw string) string {
	if raw == "" || len(raw) > 1000 || strings.ContainsAny(raw, "#\\%\t\r\n ") {
		return ""
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.RawPath != "" {
		return ""
	}

	if !oauth2SameWindowReturnPaths[u.Path] {
		return ""
	}

	return raw
}

func oauth2SameWindowStart(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	if err := checkRateLimit(e, "@clv_oauth2_same_window_start", core.RateLimitRule{MaxRequests: 30, Duration: 60}); err != nil {
		return err
	}

	if !oauth2SameWindowJSON(e) {
		return e.BadRequestError("Invalid request.", nil)
	}

	body := struct {
		Collection   string `json:"collection"`
		Provider     string `json:"provider"`
		CodeVerifier string `json:"codeVerifier"`
		ReturnTo     string `json:"returnTo"`
		LinkToken    string `json:"linkToken"`
	}{}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("Invalid request.", err)
	}

	if len(body.Collection) > 255 || len(body.Provider) > 100 || len(body.CodeVerifier) > 200 || len(body.LinkToken) > 4096 {
		return e.BadRequestError("Invalid request.", nil)
	}

	col, err := e.App.FindCachedCollectionByNameOrId(body.Collection)
	if err != nil || !col.IsAuth() || !col.OAuth2.Enabled {
		return e.BadRequestError("Invalid request.", err)
	}

	if _, found := col.OAuth2.GetProviderConfig(body.Provider); !found {
		return e.BadRequestError("Invalid request.", nil)
	}

	returnTo := oauth2SameWindowReturnTo(body.ReturnTo)
	if returnTo == "" {
		return e.BadRequestError("Invalid request.", nil)
	}

	// connecting a provider: the token must be a live sign-in of this collection
	if body.LinkToken != "" {
		rec, err := e.App.FindAuthRecordByToken(body.LinkToken, core.TokenTypeAuth)
		if err != nil || rec.Collection().Id != col.Id {
			return e.BadRequestError("Invalid request.", err)
		}
	}

	state := oauth2SameWindowStatePrefix + security.RandomString(40)
	bind := security.RandomString(40)

	authURL, ok := oauth2SameWindowLeave(e, col, state, &oauth2SameWindowFlow{
		bindHash:     oauth2SameWindowHash(bind),
		ip:           e.RealIP(),
		collection:   col.Name,
		provider:     body.Provider,
		codeVerifier: body.CodeVerifier,
		returnTo:     returnTo,
		linkToken:    body.LinkToken,
		created:      time.Now(),
		expires:      time.Now().Add(oauth2SameWindowLifetime),
	})
	if !ok {
		return e.TooManyRequestsError("", nil)
	}

	oauth2SameWindowSetCookie(e, "b", state, bind, int(oauth2SameWindowLifetime.Seconds()))

	res := struct {
		State   string `json:"state"`
		AuthURL string `json:"authURL,omitempty"`
	}{state, authURL}

	return e.JSON(http.StatusOK, res)
}

// oauth2SameWindowRedirect is the /api/oauth2-redirect branch for a state made
// by start: it records the answer with a fresh ticket, gives the ticket to this
// browser as a cookie, and sends it back to its page with only the state.
func oauth2SameWindowRedirect(e *core.RequestEvent, data OAuth2RedirectData) error {
	e.Response.Header().Set("Cache-Control", "no-store")
	e.Response.Header().Set("Referrer-Policy", "no-referrer")

	ticket := security.RandomString(40)
	returnTo, result := oauth2SameWindowFlows(e.App).answer(data.State, data.Code, data.Error, oauth2SameWindowHash(ticket))

	switch result {
	case oauth2SameWindowRecorded:
	case oauth2SameWindowStale:
		// back to the page, which says the sign-in did not complete
		e.App.Logger().Warn("Expired or already answered OAuth2 same-window attempt", "userIP", e.RealIP())
		oauth2SameWindowSetCookie(e, "b", data.State, "", -1)
		oauth2SameWindowSetCookie(e, "t", data.State, "", -1)
		return e.Redirect(http.StatusSeeOther, returnTo+"#oauth2=expired")
	default:
		// nothing to go back to (an unknown attempt, or the server restarted)
		e.App.Logger().Warn("Unknown OAuth2 same-window attempt", "userIP", e.RealIP())
		return oauth2SameWindowLostPage(e)
	}

	// Apple sends the person's name only here (see oauth2RedirectHandler)
	if data.Code != "" && data.Error == "" && data.AppleUser != "" {
		if err := parseAndStoreAppleRedirectName(e.App, oauth2RedirectAppleNameStoreKeyPrefix+data.Code, data.AppleUser); err != nil {
			e.App.Logger().Warn("Failed to parse and load Apple Redirect name data", "error", err, "userIP", e.RealIP())
		}
	}

	// Lax is enough: a cookie set by a top-level navigation's response is kept,
	// Apple's cross-site form_post included, and finish is a same-origin request
	oauth2SameWindowSetCookie(e, "t", data.State, ticket, int(oauth2SameWindowAnswerTTL.Seconds()))

	// 303 also turns Apple's form_post into a GET of the page
	return e.Redirect(http.StatusSeeOther, returnTo+"#oauth2="+data.State)
}

func oauth2SameWindowFinish(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	if !oauth2SameWindowJSON(e) {
		return oauth2SameWindowError(e, "invalid", "The sign-in is no longer valid. Start again.")
	}

	body := struct {
		State string `json:"state"`
	}{}
	if err := e.BindBody(&body); err != nil || !strings.HasPrefix(body.State, oauth2SameWindowStatePrefix) || len(body.State) > 100 {
		return oauth2SameWindowError(e, "invalid", "The sign-in is no longer valid. Start again.")
	}

	f := oauth2SameWindowFlows(e.App).take(body.State)

	bind := oauth2SameWindowCookieValue(e, "b", body.State)
	ticket := oauth2SameWindowCookieValue(e, "t", body.State)
	if bind != "" {
		oauth2SameWindowSetCookie(e, "b", body.State, "", -1)
	}
	if ticket != "" {
		oauth2SameWindowSetCookie(e, "t", body.State, "", -1)
	}

	if f == nil || time.Now().After(f.expires) || !f.answered {
		return oauth2SameWindowError(e, "invalid", "The sign-in is no longer valid. Start again.")
	}

	// the browser that started the attempt (cookie) and came back from the provider (ticket)
	if oauth2SameWindowSameHash(f.bindHash, bind) && ticket == "" {
		// the starting browser, but its ticket cookie did not arrive: a browser
		// that drops a cookie set on the provider's answer would fail here every
		// time, so say so distinctly
		e.App.Logger().Warn("OAuth2 same-window finish without the ticket cookie", "reason", "ticket_cookie_missing",
			"provider", f.provider, "userIP", e.RealIP(), "userAgent", e.Request.UserAgent())
	}
	if !oauth2SameWindowSameHash(f.bindHash, bind) || !oauth2SameWindowSameHash(f.ticketHash, ticket) {
		return oauth2SameWindowError(e, "other_browser", "The sign-in was started in another browser.")
	}

	if f.errMsg != "" || f.code == "" {
		return oauth2SameWindowError(e, "provider", "The provider did not complete the sign-in.")
	}

	expectOAuth2Fresh(e.App, f)

	return e.JSON(http.StatusOK, map[string]any{
		"collection":   f.collection,
		"provider":     f.provider,
		"code":         f.code,
		"codeVerifier": f.codeVerifier,
		"linkToken":    f.linkToken,
	})
}

func oauth2SameWindowError(e *core.RequestEvent, code, message string) error {
	return e.JSON(http.StatusBadRequest, map[string]any{
		"status":  http.StatusBadRequest,
		"message": message,
		"data":    map[string]any{"oauth2": map[string]any{"code": code}},
	})
}

// a page for an answer with no attempt to go back to; in an app's sign-in
// sheet a "close this window" page would be a dead end
func oauth2SameWindowLostPage(e *core.RequestEvent) error {
	text := NewPageText(e, "")

	h := e.Response.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/html; charset=utf-8")
	e.Response.WriteHeader(http.StatusBadRequest)

	return oauth2SameWindowLostTemplate.Execute(e.Response, struct{ Text *PageText }{text})
}

var oauth2SameWindowLostTemplate = template.Must(template.New("lost").Parse(WithFavicon(`<!doctype html>
<html lang="{{.Text.Lang}}"{{.Text.Attrs}}>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Text.T "js.oidc.oauthReturnFailed"}} | {{.Text.Brand}}</title>
` + FaviconMarker + `<link rel="stylesheet" href="` + accountPagesCSSURL() + `"></head>
<body><main class="card"><p class="msg err" role="alert">{{.Text.T "js.oidc.oauthLost"}}</p></main></body>
</html>`)))
