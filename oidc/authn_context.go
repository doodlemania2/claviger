package oidc

import (
	"slices"

	"github.com/doodlemania2/claviger/core"
)

// amrProvider is the amr of a sign-in that a provider vouched for. RFC 8176 and
// its registry have no value for it; "fed" is what Microsoft Entra ID uses.
const amrProvider = "fed"

// factorAMR is the amr of one method.
func factorAMR(method string) []string {
	switch method {
	case core.MFAMethodWebAuthn, core.SessionAuthMethodDiscover:
		return []string{"hwk", "user"}
	case core.MFAMethodOTP, core.MFAMethodTOTP:
		return []string{"otp"}
	case core.SessionAuthMethodSMS:
		return []string{"sms"}
	case core.MFAMethodOAuth2:
		return []string{amrProvider}
	}

	return []string{"pwd"}
}

// authnContext maps how the session was authenticated to the amr values (RFC
// 8176) and the acr the provider asserts. factors are the methods of a
// multi-factor sign-in; a session from before they were kept has none.
func authnContext(sessionMethod string, freshPasskey bool, factors ...string) ([]string, string) {
	var amr []string

	switch {
	case len(factors) > 1:
		for _, f := range factors {
			amr = append(amr, factorAMR(f)...)
		}

		amr = append(slices.Compact(amr), "mfa") // two kinds of code are one "otp"
	case sessionMethod == core.MFAMethodTOTP:
		amr = []string{"pwd", "otp", "mfa"}
	case sessionMethod == core.SessionAuthMethodMFA:
		amr = []string{"pwd", "mfa"}
	default:
		amr = factorAMR(sessionMethod)
	}

	if freshPasskey && !slices.Contains(amr, "hwk") {
		amr = append(amr, "hwk", "user")
	}

	return amr, acrOf(amr)
}

func acrOf(amr []string) string {
	switch {
	case slices.Contains(amr, "hwk"):
		return ACRPasskey
	case slices.Contains(amr, "mfa"):
		return ACRMFA
	case slices.Contains(amr, "sms"):
		return ACRSMS
	}

	return ACRPassword
}
