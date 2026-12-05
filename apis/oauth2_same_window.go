package apis

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local (#186): "Continue with Apple / Microsoft" on the hosted sign-in
// pages, in the same window.
//
// Upstream's flow (and the JS SDK's) opens the provider in a pop-up and waits
// for the code on a realtime connection, which /api/oauth2-redirect writes to.
// A native app that signs in through the system auth session (iOS
// ASWebAuthenticationSession, Android Custom Tabs) has one window: the page
// that waits is covered or gone, its realtime client is closed, and the code
// is lost. So the hosted pages use an ordinary redirect instead:
//
//  1. start: the page registers the attempt (collection, provider, PKCE
//     verifier, the path to come back to, and the account token when it is
//     connecting a provider to a signed-in account). The server keeps it for
//     ten minutes under a random state with the prefix below, and binds it to
//     this browser with an HttpOnly cookie (only its hash is kept).
//  2. The browser goes to the provider with that state. /api/oauth2-redirect
//     sees the prefix, stores the provider's answer on the attempt, and sends
//     the browser back to the page (303), with only the state in the fragment.
//  3. finish: the page posts the state; with the same browser's cookie it gets
//     the code and verifier once (the attempt is deleted on the first try),
//     and exchanges them at auth-with-oauth2 as before.
//
// The code never travels in a URL, a state is worthless in another browser,
// and an attempt is redeemed once. Attempts are held in memory: with several
// replicas (CLAVIGER_MULTI_REPLICA) the provider's answer must reach the
// replica that started the attempt, or the person starts again.

const (
	oauth2SameWindowStatePrefix = "clvsw_"
	oauth2SameWindowCookie      = "claviger_oauth2_bind"
	oauth2SameWindowPath        = "/api/oauth2-same-window"
	oauth2SameWindowLifetime    = 10 * time.Minute
	oauth2SameWindowMaxFlows    = 10000
	oauth2SameWindowStoreKey    = "@clvOAuth2SameWindow"

	// where a hosted page may ask to come back to
	oauth2SameWindowReturnPrefix = "/oidc/"
)

type oauth2SameWindowFlow struct {
	bindHash     string
	collection   string
	provider     string
	codeVerifier string
	returnTo     string
	linkToken    string
	expires      time.Time

	// set by /api/oauth2-redirect
	answered bool
	code     string
	errMsg   string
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

// put stores a new attempt; it drops expired ones first and refuses when full.
func (s *oauth2SameWindowStore) put(state string, f *oauth2SameWindowFlow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for k, v := range s.flows {
		if now.After(v.expires) {
			delete(s.flows, k)
		}
	}

	if len(s.flows) >= oauth2SameWindowMaxFlows {
		return false
	}

	s.flows[state] = f

	return true
}

// answer records the provider's answer, once, on a live attempt.
func (s *oauth2SameWindowStore) answer(state, code, errMsg string) (returnTo string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f := s.flows[state]
	if f == nil || f.answered || time.Now().After(f.expires) {
		return "", false
	}

	f.answered = true
	f.code = code
	f.errMsg = errMsg

	return f.returnTo, true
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

func bindOAuth2SameWindow(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Func: func(se *core.ServeEvent) error {
			se.Router.POST(oauth2SameWindowPath+"/start", oauth2SameWindowStart)
			se.Router.POST(oauth2SameWindowPath+"/finish", oauth2SameWindowFinish)

			return se.Next()
		},
	})
}

func oauth2SameWindowSetCookie(e *core.RequestEvent, value string, maxAge int) {
	e.SetCookie(&http.Cookie{
		Name:     oauth2SameWindowCookie,
		Value:    value,
		Path:     oauth2SameWindowPath,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   e.Request.TLS != nil || strings.HasPrefix(e.App.Settings().Meta.AppURL, "https://"),
	})
}

func oauth2SameWindowStart(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	if err := checkRateLimit(e, "@clv_oauth2_same_window_start", core.RateLimitRule{MaxRequests: 30, Duration: 60}); err != nil {
		return err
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

	found := false
	for _, p := range col.OAuth2.Providers {
		if p.Name == body.Provider {
			found = true
			break
		}
	}
	if !found {
		return e.BadRequestError("Invalid request.", nil)
	}

	returnTo := sso.SafeReturnTo(e.App.Settings().Meta.AppURL, body.ReturnTo)
	if returnTo == "" || !strings.HasPrefix(returnTo, oauth2SameWindowReturnPrefix) || strings.Contains(returnTo, "#") {
		return e.BadRequestError("Invalid request.", nil)
	}

	state := oauth2SameWindowStatePrefix + security.RandomString(40)
	bind := security.RandomString(40)

	ok := oauth2SameWindowFlows(e.App).put(state, &oauth2SameWindowFlow{
		bindHash:     oauth2SameWindowHash(bind),
		collection:   col.Name,
		provider:     body.Provider,
		codeVerifier: body.CodeVerifier,
		returnTo:     returnTo,
		linkToken:    body.LinkToken,
		expires:      time.Now().Add(oauth2SameWindowLifetime),
	})
	if !ok {
		return e.TooManyRequestsError("", nil)
	}

	oauth2SameWindowSetCookie(e, bind, int(oauth2SameWindowLifetime.Seconds()))

	return e.JSON(http.StatusOK, map[string]any{"state": state})
}

// oauth2SameWindowRedirect is the /api/oauth2-redirect branch for a state made
// by start: it records the answer and sends the browser back to its page.
func oauth2SameWindowRedirect(e *core.RequestEvent, data OAuth2RedirectData) error {
	returnTo, ok := oauth2SameWindowFlows(e.App).answer(data.State, data.Code, data.Error)
	if !ok {
		e.App.Logger().Warn("Missing, expired or already answered OAuth2 same-window attempt", "userIP", e.RealIP())
		return oauth2FailureRedirect(e)
	}

	// Apple sends the person's name only here (see oauth2RedirectHandler)
	if data.Code != "" && data.Error == "" && data.AppleUser != "" {
		if err := parseAndStoreAppleRedirectName(e.App, oauth2RedirectAppleNameStoreKeyPrefix+data.Code, data.AppleUser); err != nil {
			e.App.Logger().Warn("Failed to parse and load Apple Redirect name data", "error", err, "userIP", e.RealIP())
		}
	}

	e.Response.Header().Set("Cache-Control", "no-store")
	e.Response.Header().Set("Referrer-Policy", "no-referrer")

	// 303 also turns Apple's form_post into a GET of the page
	return e.Redirect(http.StatusSeeOther, returnTo+"#oauth2="+data.State)
}

func oauth2SameWindowFinish(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	body := struct {
		State string `json:"state"`
	}{}
	if err := e.BindBody(&body); err != nil || !strings.HasPrefix(body.State, oauth2SameWindowStatePrefix) || len(body.State) > 100 {
		return oauth2SameWindowError(e, "invalid", "The sign-in is no longer valid. Start again.")
	}

	f := oauth2SameWindowFlows(e.App).take(body.State)
	if f == nil || time.Now().After(f.expires) || !f.answered {
		return oauth2SameWindowError(e, "invalid", "The sign-in is no longer valid. Start again.")
	}

	bind := ""
	if c, err := e.Request.Cookie(oauth2SameWindowCookie); err == nil {
		bind = c.Value
	}
	if bind == "" || subtle.ConstantTimeCompare([]byte(f.bindHash), []byte(oauth2SameWindowHash(bind))) != 1 {
		return oauth2SameWindowError(e, "other_browser", "The sign-in was started in another browser.")
	}

	oauth2SameWindowSetCookie(e, "", -1)

	if f.errMsg != "" || f.code == "" {
		return oauth2SameWindowError(e, "provider", "The provider did not complete the sign-in.")
	}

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
