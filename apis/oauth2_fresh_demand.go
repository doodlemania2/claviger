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
// An answer that proves nothing is accepted with a warning in the log: refusing
// it would lock out everybody whose provider does not say when the person signed
// in (Microsoft without the auth_time optional claim, Google without session age
// claims, plain OAuth2) or cannot be told to ask again (Google, Apple, many SAML
// providers). The session keeps what the provider did say, and the app reads it
// as provider_auth_time in its ID token. requireAuthTime in the provider's extra
// is the strict form: no proof, no sign-in.

// OAuth2NotFreshCode is the code in data.oauth2 of an auth-with-oauth2 error
// when the provider used a sign-in it already had and a new one was demanded.
const OAuth2NotFreshCode = "oauth2_not_fresh"

const (
	freshSignInClaim       = "freshFor"
	freshSignInResolverKey = "@clvFreshSignInResolver"
	oauth2FreshAttemptsKey = "@clvOAuth2FreshAttempts"
	extraRequireAuthTime   = "requireAuthTime"

	// oauth2FreshDemandSkew comes on top of oauth2FreshLoginSkew: five minutes in
	// all, for a provider or a server whose clock is off. A refusal here locks a
	// person out, and a provider sign-in of a few minutes ago is still theirs.
	oauth2FreshDemandSkew = 4 * time.Minute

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
// notes when the person signed in at the provider, if the provider says, and
// for a demanding request it checks that.
func checkOAuth2Fresh(e *core.RequestEvent, form *recordOAuth2LoginForm, provider auth.Provider, token *oauth2.Token) error {
	claims := oauth2IDTokenClaims(token)

	a := takeOAuth2Fresh(e.App, form.Code)
	if a == nil {
		setProviderAuthTime(e, oauth2AuthTime(claims))

		return nil
	}

	if a.provider != form.Provider || time.Now().After(a.expires) {
		return oauth2NotFresh(errors.New("the answer is not of this attempt"))
	}

	// without our nonce the ID token says nothing about this attempt
	if claims["nonce"] == nil {
		claims = nil
	}

	at := oauth2AuthTime(claims)

	if err := a.check(e.App, token, claims != nil, at, cast.ToBool(provider.Extra()[extraRequireAuthTime])); err != nil {
		e.App.Logger().Warn("OAuth2 sign-in refused: a new one was demanded", "provider", form.Provider, "error", err)

		return oauth2NotFresh(err)
	}

	setProviderAuthTime(e, at)
	markSignedInFresh(e, a.demand.Key)

	return nil
}

func (a *oauth2FreshAttempt) check(app core.App, token *oauth2.Token, bound bool, at time.Time, strict bool) error {
	var err error
	if bound {
		_, err = oauth2FreshLogin(a.provider, token, a.nonce, a.leftAt.Add(-a.demand.MaxAge-oauth2FreshDemandSkew))
	}

	stale := errors.Is(err, errOAuth2FreshLoginStale)
	if err != nil && !stale {
		return err
	}

	return freshSignInVerdict(app, a.provider, !at.IsZero(), stale, strict)
}

// oauth2IDTokenClaims are the claims of the ID token (nil: there is none). It
// came straight from the provider, see oauth2FreshLogin.
func oauth2IDTokenClaims(token *oauth2.Token) jwt.MapClaims {
	raw, _ := token.Extra("id_token").(string)
	claims := jwt.MapClaims{}

	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return nil
	}

	return claims
}

func oauth2AuthTime(claims jwt.MapClaims) time.Time {
	if at := cast.ToInt64(claims["auth_time"]); at > 0 {
		return time.Unix(at, 0)
	}

	return time.Time{}
}

// freshSignInVerdict decides about an answer to a demand. said: the provider
// tells when the person signed in; stale: that was too long ago.
//
// Too old is refused only where the provider was told to ask in a way it has to
// follow (Microsoft and OpenID Connect prompt=login). Everything else that is
// no proof passes, unless the administrator chose the strict form.
func freshSignInVerdict(app core.App, provider string, said, stale, strict bool) error {
	switch {
	case said && !stale:
		return nil
	case stale && (strict || provider == auth.NameMicrosoft || oauth2IsOIDC(provider)):
		return errOAuth2FreshLoginStale
	case strict:
		return errors.New("the provider does not say when the person signed in")
	}

	app.Logger().Warn("A new sign-in was demanded and the provider did not prove one",
		slog.String("provider", provider), slog.Bool("saysWhen", said))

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
