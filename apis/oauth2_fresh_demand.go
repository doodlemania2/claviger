package apis

import (
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/router"
	"github.com/doodlemania2/claviger/tools/security"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cast"
	"golang.org/x/oauth2"
)

// Fork-local: an app may ask for a new sign-in (OpenID Connect prompt=login or
// max_age). A provider with a live session of its own answers "Continue with
// ..." at once, for whoever sits at the browser, so the demand has to reach the
// provider and its answer has to be checked.
//
//   - The demand is read from the authorize request, on the server. The page
//     only says which request it is on (returnTo).
//   - start builds the provider address itself, with a nonce and the options of
//     oauth2FreshLoginOptions.
//   - auth-with-oauth2 checks the ID token of that very attempt, before any
//     account is touched, and signs the request's key into the token it issues.
//   - The provider module takes a provider sign-in for a demanding request only
//     with that key (SignedInFreshFor). A browser that hides the demand from
//     this code gets an ordinary sign-in, and the request refuses it.
//
// What stays open: a provider that does not say when the person signed in
// (Microsoft without the auth_time optional claim, Google without session age
// claims, Apple, plain OAuth2) cannot be checked. Its answer is accepted with a
// warning in the log, unless the provider's extra has requireAuthTime.

// OAuth2NotFreshCode is the code in data.oauth2 of an auth-with-oauth2 error
// when the provider used a sign-in it already had and a new one was demanded.
const OAuth2NotFreshCode = "oauth2_not_fresh"

const (
	freshSignInClaim       = "freshFor"
	freshSignInResolverKey = "@clvFreshSignInResolver"
	oauth2FreshAttemptsKey = "@clvOAuth2FreshAttempts"
	extraRequireAuthTime   = "requireAuthTime"

	// a max_age beyond this asks for nothing (and must not overflow)
	freshSignInMaxAge = 10 * 365 * 24 * time.Hour
)

// FreshSignInDemand is what an authorize request asks of the sign-in.
type FreshSignInDemand struct {
	// Key names the request in the token (a hash, never the request id).
	Key string
	// MaxAge is how old the sign-in may be; 0 for prompt=login.
	MaxAge time.Duration
}

// SetFreshSignInResolver registers how the page address a provider sign-in
// returns to is turned into the demand of its request (nil: an ordinary one).
func SetFreshSignInResolver(app core.App, resolve func(returnTo string) *FreshSignInDemand) {
	app.Store().Set(freshSignInResolverKey, resolve)
}

func freshSignInDemand(app core.App, returnTo string) *FreshSignInDemand {
	resolve, _ := app.Store().Get(freshSignInResolverKey).(func(string) *FreshSignInDemand)
	if resolve == nil {
		return nil
	}

	d := resolve(returnTo)
	if d != nil {
		d.MaxAge = min(max(d.MaxAge, 0), freshSignInMaxAge)
	}

	return d
}

// SignedInFreshFor reports whether the request's auth token is of a provider
// sign-in that was checked for the demand with this key.
func SignedInFreshFor(e *core.RequestEvent, key string) bool {
	if e.Auth == nil || key == "" {
		return false
	}

	claims, err := security.ParseJWT(getAuthTokenFromRequest(e), e.Auth.TokenKey()+e.Auth.Collection().AuthToken.Secret)
	if err != nil || claims[core.TokenClaimId] != e.Auth.Id || claims[core.TokenClaimType] != core.TokenTypeAuth {
		return false
	}

	got, _ := claims[freshSignInClaim].(string)

	return got == key
}

// markSignedInFresh signs the key into the token of the sign-in in progress.
func markSignedInFresh(e *core.RequestEvent, key string) {
	claims, _ := e.Get(requestEventKeySessionClaims).(map[string]any)
	claims = maps.Clone(claims)

	if claims == nil {
		claims = map[string]any{}
	}

	claims[freshSignInClaim] = key
	e.Set(requestEventKeySessionClaims, claims)
}

// ---- the attempt ---------------------------------------------------------------

type oauth2FreshAttempt struct {
	demand   FreshSignInDemand
	provider string
	nonce    string
	leftAt   time.Time
	expires  time.Time
}

// oauth2FreshAttempts holds the attempts whose code was handed to the page,
// by the hash of the code, until auth-with-oauth2 redeems it.
type oauth2FreshAttempts struct {
	mu     sync.Mutex
	byCode map[string]*oauth2FreshAttempt
}

func oauth2FreshAttemptsOf(app core.App) *oauth2FreshAttempts {
	return app.Store().GetOrSet(oauth2FreshAttemptsKey, func() any {
		return &oauth2FreshAttempts{byCode: map[string]*oauth2FreshAttempt{}}
	}).(*oauth2FreshAttempts)
}

// expectOAuth2Fresh keeps the demand of an answered attempt for the exchange.
func expectOAuth2Fresh(app core.App, f *oauth2SameWindowFlow) {
	if f.fresh == nil {
		return
	}

	now := time.Now()
	f.fresh.expires = now.Add(oauth2SameWindowAnswerTTL)

	s := oauth2FreshAttemptsOf(app)
	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.byCode, func(_ string, a *oauth2FreshAttempt) bool { return now.After(a.expires) })
	s.byCode[oauth2SameWindowHash(f.code)] = f.fresh
}

func takeOAuth2Fresh(app core.App, code string) *oauth2FreshAttempt {
	s := oauth2FreshAttemptsOf(app)
	s.mu.Lock()
	defer s.mu.Unlock()

	key := oauth2SameWindowHash(code)
	a := s.byCode[key]
	delete(s.byCode, key)

	return a
}

// oauth2SameWindowLeave registers the attempt. When its request demands a new
// sign-in it also returns the provider address, ending in an empty
// redirect_uri like the ones of auth-methods; otherwise that is empty and the
// page uses the ordinary one.
func oauth2SameWindowLeave(e *core.RequestEvent, col *core.Collection, state string, f *oauth2SameWindowFlow) (string, bool) {
	authURL := ""

	if d := freshSignInDemand(e.App, f.returnTo); d != nil && f.linkToken == "" {
		f.fresh = &oauth2FreshAttempt{demand: *d, provider: f.provider, nonce: security.RandomString(32), leftAt: f.created}

		var err error
		if authURL, err = oauth2FreshAuthURL(col, state, f); err != nil {
			e.App.Logger().Warn("Failed to ask the OAuth2 provider for a new sign-in", "provider", f.provider, "error", err)

			return "", false
		}
	}

	return authURL, oauth2SameWindowFlows(e.App).put(state, f)
}

func oauth2FreshAuthURL(col *core.Collection, state string, f *oauth2SameWindowFlow) (string, error) {
	cfg, ok := col.OAuth2.GetProviderConfig(f.provider)
	if !ok {
		return "", errors.New("unknown provider")
	}

	provider, err := cfg.InitProvider()
	if err != nil {
		return "", err
	}

	// the ID token carries the nonce and says when the person signed in
	if oauth2AsksForIDToken(f.provider) && !slices.Contains(provider.Scopes(), "openid") {
		provider.SetScopes(append(slices.Clone(provider.Scopes()), "openid"))
	}

	opts := append(oauth2FreshLoginOptions(f.provider), oauth2.SetAuthURLParam("nonce", f.fresh.nonce))

	switch f.provider {
	case auth.NameApple:
		opts = append(opts, oauth2.SetAuthURLParam("response_mode", "form_post"))
	case auth.NameGoogle:
		// Google leaves the claim out unless the app has session age claims on
		opts = append(opts, oauth2.SetAuthURLParam("claims", `{"id_token":{"auth_time":{"essential":true}}}`))
	}

	if provider.PKCE() {
		opts = append(opts, oauth2.SetAuthURLParam("code_challenge", security.S256Challenge(f.codeVerifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"))
	}

	return provider.BuildAuthURL(state, opts...) + "&redirect_uri=", nil
}

// oauth2AsksForIDToken: Apple always sends an ID token, these with "openid".
func oauth2AsksForIDToken(provider string) bool {
	return provider == auth.NameMicrosoft || provider == auth.NameGoogle || oauth2IsOIDC(provider)
}

// ---- the answer ----------------------------------------------------------------

// checkOAuth2Fresh is called by auth-with-oauth2 once the code is redeemed. It
// does nothing for an ordinary sign-in.
func checkOAuth2Fresh(e *core.RequestEvent, form *recordOAuth2LoginForm, provider auth.Provider, token *oauth2.Token) error {
	a := takeOAuth2Fresh(e.App, form.Code)
	if a == nil {
		return nil
	}

	if a.provider != form.Provider || time.Now().After(a.expires) {
		return oauth2NotFresh(errors.New("the answer is not of this attempt"))
	}

	_, err := oauth2FreshLogin(form.Provider, token, a.nonce, a.leftAt.Add(-a.demand.MaxAge))
	if err == nil {
		err = oauth2FreshUnsaid(e.App, form.Provider, token, cast.ToBool(provider.Extra()[extraRequireAuthTime]))
	}

	if err != nil {
		e.App.Logger().Warn("OAuth2 sign-in refused: a new one was demanded", "provider", form.Provider, "error", err)

		return oauth2NotFresh(err)
	}

	markSignedInFresh(e, a.demand.Key)

	return nil
}

// oauth2FreshUnsaid decides about an answer that does not say when the person
// signed in.
func oauth2FreshUnsaid(app core.App, provider string, token *oauth2.Token, required bool) error {
	claims := jwt.MapClaims{}

	raw, _ := token.Extra("id_token").(string)
	if raw != "" {
		_, _, _ = jwt.NewParser().ParseUnverified(raw, claims) // oauth2FreshLogin parsed it
	} else if oauth2AsksForIDToken(provider) {
		return errors.New("the ID token that was asked for is missing")
	}

	return freshSignInUnsaid(app, provider, cast.ToInt64(claims["auth_time"]) > 0, required)
}

// freshSignInUnsaid accepts a sign-in of unknown age only where the provider
// is not obliged to tell: OpenID Connect requires auth_time when max_age is
// sent, Microsoft, Google, Apple and plain OAuth2 leave it out.
func freshSignInUnsaid(app core.App, provider string, said, required bool) error {
	if said {
		return nil
	}

	if required || oauth2IsOIDC(provider) {
		return errors.New("the provider does not say when the person signed in")
	}

	app.Logger().Warn("A new sign-in was demanded and the provider does not say whether it asked",
		slog.String("provider", provider))

	return nil
}

func oauth2NotFresh(err error) error {
	res := router.NewBadRequestError("The provider did not ask for a new sign-in.", err)
	res.Data = map[string]any{"oauth2": map[string]any{
		"code": OAuth2NotFreshCode, "message": "The provider used a sign-in it already had. A new one is required.",
	}}

	return res
}

// ---- enterprise single sign-on ---------------------------------------------------

// freshSignInKind names the provider behind an OpenID Connect issuer: Entra ID
// and Google follow their own rules, not those of the specification.
func freshSignInKind(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return auth.NameOIDC
	}

	switch strings.ToLower(u.Hostname()) {
	case "login.microsoftonline.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn", "sts.windows.net":
		return auth.NameMicrosoft
	case "accounts.google.com":
		return auth.NameGoogle
	}

	return auth.NameOIDC
}

// FreshSignInParams are oauth2FreshLoginOptions as query parameters.
func FreshSignInParams(issuer string) url.Values {
	conf := oauth2.Config{}
	u, err := url.Parse(conf.AuthCodeURL("", oauth2FreshLoginOptions(freshSignInKind(issuer))...))
	if err != nil {
		return nil
	}

	q := u.Query()
	for _, k := range []string{"response_type", "client_id", "state"} {
		q.Del(k)
	}

	return q
}
