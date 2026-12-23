package apis

import (
	"net/url"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/spf13/cast"
)

// Fork-local: a demanded new sign-in (oauth2_fresh_demand.go) through an
// organization's identity provider.

// ssoFreshParams is what sso.Start adds for a page whose request demands a new
// sign-in; nil for an ordinary one.
func ssoFreshParams(app core.App, returnTo string) func(issuer string) url.Values {
	if freshSignInDemand(app, returnTo) == nil {
		return nil
	}

	return FreshSignInParams
}

// ssoCheckFresh is sso.CallbackInput.CheckFresh: it returns the key of the
// demand that the sign-in met, or that it did not meet it.
func ssoCheckFresh(app core.App) func(string, *sso.Connection, time.Time, time.Time) (string, bool) {
	return func(returnTo string, c *sso.Connection, leftAt, authTime time.Time) (string, bool) {
		d := freshSignInDemand(app, returnTo)
		if d == nil {
			return "", true
		}

		if !authTime.IsZero() && authTime.Before(leftAt.Add(-d.MaxAge-oauth2FreshLoginSkew)) {
			return "", false
		}

		// a SAML assertion always says; an ID token of a provider that follows
		// OpenID Connect does too
		kind := auth.NameOIDC
		if c.Type != core.SSOTypeSAML {
			kind = freshSignInKind(c.Issuer)
		}

		err := freshSignInUnsaid(app, kind, !authTime.IsZero(), cast.ToBool(c.Config[extraRequireAuthTime]))

		return d.Key, err == nil
	}
}

// ssoRedeem trades the one-time code for the account, and keeps the proof of a
// demanded new sign-in for the token.
func ssoRedeem(e *core.RequestEvent, code string) (*core.Record, error) {
	user, proof, err := sso.Exchange(e.App, code, ssoBindValue(e))
	if err == nil && proof != "" {
		markSignedInFresh(e, proof)
	}

	return user, err
}
