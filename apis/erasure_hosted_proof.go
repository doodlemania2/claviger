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
	"github.com/doodlemania2/claviger/tools/types"
	"golang.org/x/oauth2"
)

// Fork-local: how a person proves a deletion on the hosted page.

// hostedErasureMethods is what the account can prove itself with.
type hostedErasureMethods struct {
	passkey   bool
	only      bool // the passkey is the only proof
	password  bool
	providers []core.OAuth2ProviderConfig // linked to the account and set up
}

func hostedErasureMethodsOf(app core.App, rec *core.Record) (*hostedErasureMethods, error) {
	col := rec.Collection()
	m := &hostedErasureMethods{}

	if err := m.loadPasskeys(app, rec); err != nil {
		return nil, err
	}

	m.password = !m.only && col.PasswordAuth.Enabled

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

func (m *hostedErasureMethods) loadPasskeys(app core.App, rec *core.Record) error {
	if !rec.Collection().WebAuthn.Enabled {
		return nil
	}

	rows, scope, err := loadWebAuthnCredentialRows(app, rec.Collection(), rec)
	if err != nil {
		return err
	}

	for _, r := range rows {
		if scope.usable(r) {
			m.passkey = true
			m.only = m.only || hostedErasureSettled(rec, r.GetDateTime("created"))
		}
	}

	return nil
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

// a sign-in connected to an account more recently than this may be a thief's
const hostedErasureSettledAge = 30 * 24 * time.Hour

// hostedErasureSettled reports whether a sign-in method that was added at this
// time is the person's own beyond doubt: it has been there for a while, or it
// came with the account. Whoever holds a stolen session can connect their own
// provider account to it, and would then prove the deletion with that.
func hostedErasureSettled(rec *core.Record, added types.DateTime) bool {
	if added.IsZero() {
		return false
	}

	if time.Since(added.Time()) >= hostedErasureSettledAge {
		return true
	}

	// only the date Claviger sets itself: nobody can write it
	if _, ok := rec.Collection().Fields.GetByName("created").(*core.AutodateField); !ok {
		return false
	}

	made := rec.GetDateTime("created")

	return !made.IsZero() && added.Time().Sub(made.Time()).Abs() < time.Minute
}

// hostedErasureSignInWorth: an account with a second factor is only proved for
// certain by a passkey.
func hostedErasureSignInWorth(app core.App, rec *core.Record, linked types.DateTime, fresh bool) core.ErasureAssurance {
	if !hostedErasureSettled(rec, linked) {
		return core.ErasureAssuranceRecent
	}

	if !fresh || rec.Collection().MFA.Enabled {
		return core.ErasureAssuranceKnown
	}

	if totp, err := core.HasActiveTOTP(app, rec); err != nil || totp {
		return core.ErasureAssuranceKnown
	}

	return core.ErasureAssuranceStrong
}

// hostedErasurePasskeyWorth: a new passkey is worth no more than a new link.
// The first one only takes a recent sign-in (requirePasskeyEnrolmentProof), and
// a link someone else just made gives them that. For the same reason a new
// passkey does not shut out the sign-ins the account had before it.
func hostedErasurePasskeyWorth(app core.App, rec *core.Record, credentialId string) core.ErasureAssurance {
	rows, _, err := loadWebAuthnCredentialRows(app, rec.Collection(), rec)
	if err != nil {
		return core.ErasureAssuranceRecent
	}

	for _, r := range rows {
		if r.GetString("credentialId") == credentialId && hostedErasureSettled(rec, r.GetDateTime("created")) {
			return core.ErasureAssuranceStrong
		}
	}

	return core.ErasureAssuranceRecent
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
		e.App.Logger().Warn("An account deletion was tried with a sign-in that is not connected to the account",
			"collection", rec.Collection().Name, "record", rec.Id, "provider", cfg.Name, "userIP", e.RealIP())

		return nil, nil, errHostedErasureWrongAccount
	}

	fresh, err := hostedErasureFreshLogin(cfg.Name, token, a.nonce, a.leftAt)
	if err != nil {
		return nil, nil, err
	}

	return &hostedErasureProof{
		method: core.ErasureProofProvider, provider: cfg.Name, at: time.Now(),
		assurance: hostedErasureSignInWorth(e.App, rec, link.Created(), fresh),
	}, hostedErasureToken(provider, cfg.Name, token), nil
}

// hostedErasureFreshLogin reports whether the provider says that the person
// signed in just now. No provider is believed without saying so.
//
// An old sign-in is refused, so that the person tries again, only where a new
// one was asked for. Apple has no way to ask, so there it just does not count.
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

	return fresh, nil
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
