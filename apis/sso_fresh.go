package apis

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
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

// ssoKindSAML: a SAML provider may ignore ForceAuthn, and then says so with an
// old AuthnInstant.
const ssoKindSAML = "saml"

// ssoCheckFresh is sso.CallbackInput.CheckFresh. It returns what the flow keeps
// for ssoRedeem (when the person signed in at the provider, and the key of the
// demand that was met), or false when the demand was not met.
func ssoCheckFresh(app core.App) func(string, *sso.Connection, time.Time, time.Time) (string, bool) {
	return func(returnTo string, c *sso.Connection, leftAt, authTime time.Time) (string, bool) {
		d := freshSignInDemand(app, returnTo)
		if d == nil {
			return ssoFreshNote(authTime, ""), true
		}

		kind := ssoKindSAML
		if c.Type != core.SSOTypeSAML {
			kind = freshSignInKind(c.Issuer)
		}

		said := !authTime.IsZero()
		stale := said && authTime.Before(leftAt.Add(-d.MaxAge-oauth2FreshDemandSkew-oauth2FreshLoginSkew))
		err := freshSignInVerdict(app, kind, said, stale, cast.ToBool(c.Config[extraRequireAuthTime]))

		return ssoFreshNote(authTime, d.Key), err == nil
	}
}

func ssoFreshNote(at time.Time, key string) string {
	unix := int64(0)
	if !at.IsZero() {
		unix = at.Unix()
	}

	return strconv.FormatInt(unix, 10) + "." + key
}

// ssoRedeem trades the one-time code for the account, and keeps what
// ssoCheckFresh noted for the token and the session.
func ssoRedeem(e *core.RequestEvent, code string) (*core.Record, error) {
	user, note, err := sso.Exchange(e.App, code, ssoBindValue(e))
	if err != nil {
		return user, err
	}

	at, key, _ := strings.Cut(note, ".")

	if unix := cast.ToInt64(at); unix > 0 {
		setProviderAuthTime(e, time.Unix(unix, 0))
	}

	if key != "" {
		markSignedInFresh(e, key)
	}

	return user, nil
}
