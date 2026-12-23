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
	settled   bool // it has had one for a while
	older     bool // it has something older than a new passkey to sign in with
	waits     bool // a waiting period can take the place of the emailed link
	password  bool
	code      bool                        // sent by email
	providers []core.OAuth2ProviderConfig // linked to the account and set up
}

func hostedErasureMethodsOf(app core.App, rec *core.Record) (*hostedErasureMethods, error) {
	col := rec.Collection()
	m := &hostedErasureMethods{waits: core.HostedErasureWaits(app, col)}

	if err := m.loadPasskeys(app, rec); err != nil {
		return nil, err
	}

	m.password = m.others() && col.PasswordAuth.Enabled
	m.code = m.others() && col.OTP.Enabled && core.ErasureUsableEmail(rec)

	links, err := app.FindAllExternalAuthsByRecord(rec)
	if err != nil {
		return nil, err
	}

	m.loadProviders(col, links)

	// the address of someone who gets codes works, so the emailed link does too
	m.older = m.settled || m.password || (m.code && rec.Verified()) || slices.ContainsFunc(links, m.olderLink)

	return m, nil
}

// olderLink: also of a provider that is still there to sign in with.
func (m *hostedErasureMethods) olderLink(l *core.ExternalAuth) bool {
	return hostedErasureOlderLink(l) && (hostedErasureIsSSO(l) || m.provider(l.Provider()) != nil)
}

func (m *hostedErasureMethods) loadProviders(col *core.Collection, links []*core.ExternalAuth) {
	if !col.OAuth2.Enabled {
		return
	}

	for _, p := range col.OAuth2.Providers {
		if slices.ContainsFunc(links, func(l *core.ExternalAuth) bool { return l.Provider() == p.Name }) {
			m.providers = append(m.providers, p)
		}
	}
}

// others reports whether something else than the passkey may prove a deletion.
// An account that has had a passkey for a while is proved by that. People lose
// passkeys, so where the waiting period is on, the older ways may start one.
func (m *hostedErasureMethods) others() bool {
	return !m.settled || m.waits
}

// worth caps what those other ways can do then: they never delete at once.
func (m *hostedErasureMethods) worth(method string, a core.ErasureAssurance) core.ErasureAssurance {
	if m.settled && method != core.ErasureProofPasskey && a == core.ErasureAssuranceStrong {
		return core.ErasureAssuranceKnown
	}

	return a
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
			m.settled = m.settled || hostedErasureSettled(r.GetDateTime("created"))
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

// hostedErasureSettled reports whether a sign-in method has been there for a
// while. Whoever holds a stolen session can connect their own provider account,
// or add a passkey, and would then prove the deletion with that.
//
// Never compare with the age of the account: most collections do not have it.
func hostedErasureSettled(added types.DateTime) bool {
	return !added.IsZero() && time.Since(added.Time()) >= hostedErasureSettledAge
}

// hostedErasureOlderLink: the connection was there before a thief of today, or
// made the account.
func hostedErasureOlderLink(l *core.ExternalAuth) bool {
	return hostedErasureSettled(l.Created()) ||
		l.Origin() == core.ExternalAuthOriginSignUp || l.Origin() == core.ExternalAuthOriginExisting
}

// hostedErasureIsSSO: an organization's single sign-on (sso.ExternalAuthProvider).
// It cannot prove a deletion on the page.
func hostedErasureIsSSO(l *core.ExternalAuth) bool { return strings.HasPrefix(l.Provider(), "sso:") }

// hostedErasureSignInWorth: an account with a second factor is only proved for
// certain by a passkey.
func hostedErasureSignInWorth(app core.App, rec *core.Record, link *core.ExternalAuth, fresh bool) core.ErasureAssurance {
	switch {
	case hostedErasureSettled(link.Created()), link.Origin() == core.ExternalAuthOriginSignUp:
	case link.Origin() == core.ExternalAuthOriginExisting:
		return core.ErasureAssuranceKnown // probably the first one, but nobody saw it
	default:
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

// hostedErasurePasskeyWorth: the first passkey only takes a recent sign-in
// (requirePasskeyEnrolmentProof), and a link someone else just made gives them
// that. So a new passkey counts for no more than such a link while the account
// has anything older, and does not shut the older ones out.
func hostedErasurePasskeyWorth(app core.App, rec *core.Record, m *hostedErasureMethods, credentialId string) core.ErasureAssurance {
	rows, _, err := loadWebAuthnCredentialRows(app, rec.Collection(), rec)
	if err != nil {
		return core.ErasureAssuranceRecent
	}

	for _, r := range rows {
		if r.GetString("credentialId") == credentialId && hostedErasureSettled(r.GetDateTime("created")) {
			return core.ErasureAssuranceStrong
		}
	}

	if m.older {
		return core.ErasureAssuranceRecent
	}

	return core.ErasureAssuranceNewPasskey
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
		assurance: hostedErasureSignInWorth(e.App, rec, link, fresh),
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
