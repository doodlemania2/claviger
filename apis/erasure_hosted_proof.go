package apis

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/security"
	"golang.org/x/oauth2"
)

// Fork-local: how a person proves a deletion on the hosted page.

// hostedErasureMethods is what the account can prove itself with.
type hostedErasureMethods struct {
	passkey   bool
	password  bool
	providers []core.OAuth2ProviderConfig // linked to the account and set up
}

func hostedErasureMethodsOf(app core.App, rec *core.Record) (*hostedErasureMethods, error) {
	col := rec.Collection()
	m := &hostedErasureMethods{}

	if col.WebAuthn.Enabled {
		n, err := countUsablePasskeys(app, col, rec)
		if err != nil {
			return nil, err
		}

		m.passkey = n > 0
	}

	m.password = !m.passkey && col.PasswordAuth.Enabled

	if !col.OAuth2.Enabled {
		return m, nil
	}

	links, err := app.FindAllExternalAuthsByRecord(rec)
	if err != nil {
		return nil, err
	}

	for _, p := range col.OAuth2.Providers {
		if slices.ContainsFunc(links, func(l *core.ExternalAuth) bool { return l.Provider() == p.Name }) {
			m.providers = append(m.providers, p)
		}
	}

	return m, nil
}

func (m *hostedErasureMethods) provider(name string) *core.OAuth2ProviderConfig {
	for i := range m.providers {
		if m.providers[i].Name == name {
			return &m.providers[i]
		}
	}

	return nil
}

// revocable are the linked providers whose connection Claviger can end but has
// no token for yet.
func (m *hostedErasureMethods) revocable(have []core.ErasureProviderToken) []core.OAuth2ProviderConfig {
	var out []core.OAuth2ProviderConfig

	for _, p := range m.providers {
		if core.ErasureRevocable(p.Name) &&
			!slices.ContainsFunc(have, func(t core.ErasureProviderToken) bool { return t.Provider == p.Name }) {
			out = append(out, p)
		}
	}

	return out
}

// hostedErasureStrong: an account with a second factor is only proved for
// certain by a passkey.
func hostedErasureStrong(app core.App, rec *core.Record, strong bool) bool {
	if !strong || rec.Collection().MFA.Enabled {
		return false
	}

	totp, err := core.HasActiveTOTP(app, rec)

	return err == nil && !totp
}

// ---- a sign-in at the provider ------------------------------------------------

func hostedErasurePurpose(ref string) string { return "erasure:" + ref }

// hostedErasureLeave registers an attempt at the provider and returns the
// address to send the browser to. The verifier and the code never reach the
// page.
func hostedErasureLeave(e *core.RequestEvent, a *hostedErasure, rec *core.Record, cfg *core.OAuth2ProviderConfig) (string, error) {
	provider, err := hostedErasureProvider(e, cfg)
	if err != nil {
		return "", err
	}

	state := oauth2SameWindowStatePrefix + security.RandomString(40)
	bind := security.RandomString(40)
	verifier := security.RandomString(43)
	nonce := security.RandomString(32)
	now := time.Now()

	ok := hostedErasures(e.App).update(a.ref, func(a *hostedErasure) bool {
		a.nonce, a.leftAt = nonce, now

		return true
	})

	ok = ok && oauth2SameWindowFlows(e.App).put(state, &oauth2SameWindowFlow{
		bindHash:     oauth2SameWindowHash(bind),
		ip:           e.RealIP(),
		collection:   rec.Collection().Name,
		provider:     cfg.Name,
		codeVerifier: verifier,
		returnTo:     hostedErasurePath + "?request=" + a.ref,
		purpose:      hostedErasurePurpose(a.ref),
		created:      now,
		expires:      now.Add(oauth2SameWindowLifetime),
	})
	if !ok {
		return "", errHostedErasureBusy
	}

	oauth2SameWindowSetCookie(e, "b", state, bind, int(oauth2SameWindowLifetime.Seconds()))

	return provider.BuildAuthURL(state, hostedErasureAuthOptions(provider, cfg.Name, verifier, nonce)...), nil
}

func hostedErasureProvider(e *core.RequestEvent, cfg *core.OAuth2ProviderConfig) (auth.Provider, error) {
	provider, err := cfg.InitProvider()
	if err != nil {
		return nil, err
	}

	provider.SetContext(e.Request.Context())
	provider.SetRedirectURL(strings.TrimRight(e.App.Settings().Meta.AppURL, "/") + "/api/oauth2-redirect")

	// the id_token says when the person signed in, and carries the nonce
	if cfg.Name == auth.NameMicrosoft && !slices.Contains(provider.Scopes(), "openid") {
		provider.SetScopes(append(slices.Clone(provider.Scopes()), "openid"))
	}

	return provider, nil
}

// hostedErasureAuthOptions asks for a real sign-in where the provider has a
// way to. Apple has none (see the spec).
func hostedErasureAuthOptions(provider auth.Provider, name, verifier, nonce string) []oauth2.AuthCodeOption {
	opts := []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", nonce)}

	if provider.PKCE() {
		opts = append(opts, oauth2.SetAuthURLParam("code_challenge", security.S256Challenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"))
	}

	if name == auth.NameApple {
		opts = append(opts, oauth2.SetAuthURLParam("response_mode", "form_post"))
	}

	return append(opts, oauth2FreshLoginOptions(name)...)
}

var (
	errHostedErasureProvider     = errors.New("provider")
	errHostedErasureWrongAccount = errors.New("wrong_account")
	errHostedErasureStale        = errors.New("stale_login")
)

// hostedErasureReturn redeems the provider's answer: the identity must be the
// one already linked to this account. It returns the proof, and the token to
// revoke when the provider has one. Nothing is linked or created.
func hostedErasureReturn(e *core.RequestEvent, a *hostedErasure, rec *core.Record, f *oauth2SameWindowFlow, cfg *core.OAuth2ProviderConfig) (*hostedErasureProof, *core.ErasureProviderToken, error) {
	provider, err := hostedErasureProvider(e, cfg)
	if err != nil {
		return nil, nil, errHostedErasureProvider
	}

	var opts []oauth2.AuthCodeOption
	if provider.PKCE() {
		opts = append(opts, oauth2.SetAuthURLParam("code_verifier", f.codeVerifier))
	}

	token, err := provider.FetchToken(f.code, opts...)
	if err != nil {
		e.App.Logger().Warn("Failed to redeem the provider sign-in of an account deletion", "provider", cfg.Name, "userIP", e.RealIP())

		return nil, nil, errHostedErasureProvider
	}

	user, err := provider.FetchAuthUser(token)
	if err != nil || user.Id == "" {
		return nil, nil, errHostedErasureProvider
	}

	link, err := e.App.FindFirstExternalAuthByExpr(dbx.HashExp{
		"collectionRef": rec.Collection().Id, "provider": cfg.Name, "providerId": user.Id,
	})
	if err != nil || link.RecordRef() != rec.Id {
		return nil, nil, errHostedErasureWrongAccount
	}

	strong, err := hostedErasureFreshLogin(cfg.Name, token, a.nonce, a.leftAt)
	if err != nil {
		return nil, nil, err
	}

	return &hostedErasureProof{
		method: core.ErasureProofProvider, provider: cfg.Name, at: time.Now(),
		strong: hostedErasureStrong(e.App, rec, strong),
	}, hostedErasureToken(provider, cfg.Name, token), nil
}

// hostedErasureFreshLogin reports whether the sign-in counts as a strong proof.
//
// Apple is the exception in both directions. It neither documents a way to
// force a sign-in nor promises an auth_time, so a missing or old one proves
// nothing. What it does is ask the person on its own sheet each time. That is
// accepted as strong when the token does not say the sign-in is old; skipEmail
// is off by default, and the spec tells an operator what they accept.
func hostedErasureFreshLogin(name string, token *oauth2.Token, nonce string, leftAt time.Time) (bool, error) {
	fresh, err := oauth2FreshLogin(name, token, nonce, leftAt)

	switch {
	case errors.Is(err, errOAuth2FreshLoginStale) && name == auth.NameApple:
		return false, nil
	case errors.Is(err, errOAuth2FreshLoginStale):
		return false, errHostedErasureStale // prompt=login was dropped on the way
	case err != nil:
		return false, errHostedErasureProvider
	}

	return fresh || name == auth.NameApple, nil
}

func hostedErasureToken(provider auth.Provider, name string, token *oauth2.Token) *core.ErasureProviderToken {
	if _, ok := provider.(auth.TokenRevoker); !ok {
		return nil
	}

	if token.RefreshToken != "" {
		return &core.ErasureProviderToken{Provider: name, Token: token.RefreshToken, Hint: "refresh_token"}
	}

	return &core.ErasureProviderToken{Provider: name, Token: token.AccessToken, Hint: "access_token"}
}

// ---- the password --------------------------------------------------------------

// hostedErasurePassword shares its limit with POST /api/me/erasure.
func hostedErasurePassword(e *core.RequestEvent, rec *core.Record, password string) *hostedErasureFailure {
	if err := checkRateLimit(e, "@pb_gdpr_erase_"+rec.Id, dataExportRateRule(10)); err != nil {
		return &hostedErasureFailure{http.StatusTooManyRequests, "rate_limited"}
	}

	if password == "" || !rec.ValidatePassword(password) {
		return &hostedErasureFailure{http.StatusBadRequest, "password"}
	}

	return nil
}
