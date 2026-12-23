package apis

import (
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: what is known about the sign-in in progress beyond its method,
// kept on the request until attachSession writes it on the session. The OpenID
// Connect provider tells the apps (amr, provider_auth_time).

const requestEventKeySignInFacts = "__clavigerSignInFacts"

func signInFactsOf(e *core.RequestEvent) core.SessionFacts {
	f, _ := e.Get(requestEventKeySignInFacts).(core.SessionFacts)

	return f
}

// setProviderAuthTime notes when the person signed in at the provider, as the
// provider says. Zero: it does not say.
func setProviderAuthTime(e *core.RequestEvent, at time.Time) {
	f := signInFactsOf(e)
	f.ProviderAuthTime = at
	e.Set(requestEventKeySignInFacts, f)
}

// rememberFirstFactor keeps on the pending MFA session what a provider said as
// first factor: the session is only created by the second one.
func rememberFirstFactor(e *core.RequestEvent, mfa *core.MFA) {
	if at := signInFactsOf(e).ProviderAuthTime; !at.IsZero() {
		dt, _ := types.ParseDateTime(at.UTC())
		mfa.Set("providerAuthTime", dt)
	}

	claims, _ := e.Get(requestEventKeySessionClaims).(map[string]any)
	if key, _ := claims[freshSignInClaim].(string); key != "" {
		mfa.Set("freshFor", key)
	}
}

// recallFirstFactor is the other half, at the second factor.
func recallFirstFactor(e *core.RequestEvent, mfa *core.MFA, second string) {
	f := signInFactsOf(e)
	f.Factors = []string{mfa.Method(), second}

	if mfa.Method() == core.MFAMethodOAuth2 {
		f.ProviderAuthTime = mfa.GetDateTime("providerAuthTime").Time()

		if key := mfa.GetString("freshFor"); key != "" {
			markSignedInFresh(e, key)
		}
	}

	e.Set(requestEventKeySignInFacts, f)
}
