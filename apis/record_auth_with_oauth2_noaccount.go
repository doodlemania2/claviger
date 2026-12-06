package apis

import (
	"errors"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// Fork-local: auth-with-oauth2 says, in a machine-readable way, that the
// provider identity matches no account and a new one could not be created.
//
// That happens when the identity is not linked yet, its email matches no
// account (Apple's Hide My Email, another address, an account without an email)
// and the collection's create rule, or its validation, refuses the new record.
// Upstream answers with the create endpoint's own error ("Only superusers can
// perform this action.", "Failed to create record.", field errors), which a
// client cannot tell apart from other failures. The status and message are kept
// as they are; the error data gains
//
//	"oauth2": {"code": "oauth2_no_account", "message": "..."}
//
// so a client (the hosted sign-in page) can offer to connect the identity to an
// existing account after another sign-in: auth-with-oauth2 with that account's
// token links it.

// OAuth2NoAccountCode is the code in data.oauth2 of an auth-with-oauth2 error
// when no account matches the identity and none could be created.
const OAuth2NoAccountCode = "oauth2_no_account"

// oauth2AppleRelayDomain is the domain of Apple's Hide My Email addresses.
const oauth2AppleRelayDomain = "privaterelay.appleid.com"

// oauth2EmailDomain returns the lowercased part of the address after the last
// "@", or "none" when there is no address. It never returns the local part.
func oauth2EmailDomain(email string) string {
	i := strings.LastIndex(email, "@")
	if i < 0 || i == len(email)-1 {
		return "none"
	}

	domain := strings.ToLower(strings.TrimSpace(email[i+1:]))

	// the address comes from the provider; a DNS name is at most 253 characters
	if len(domain) > maxLoggedEmailDomain {
		n := maxLoggedEmailDomain
		for n > 0 && !utf8.RuneStart(domain[n]) {
			n-- // cut on a character boundary, never inside a multi-byte rune
		}
		domain = domain[:n]
	}

	return domain
}

const maxLoggedEmailDomain = 253

// logOAuth2NoAccount writes one WARN line for a refused sign-in so a deployment
// can tell a Hide My Email address or a second account from a broken link.
// Only the collection, the provider and the email domain are logged: never the
// address, the provider user id, the name or a token.
func logOAuth2NoAccount(e *core.RecordAuthWithOAuth2RequestEvent) {
	domain := oauth2EmailDomain(e.OAuth2User.Email)

	e.App.Logger().Warn(
		"OAuth2 sign-in refused: no matching account and none could be created",
		slog.String("collection", e.Collection.Name),
		slog.String("provider", e.ProviderName),
		slog.String("emailDomain", domain),
		slog.Bool("relay", domain == oauth2AppleRelayDomain),
		slog.String("reason", "no_account"),
	)
}

func markOAuth2NoAccount(e *core.RecordAuthWithOAuth2RequestEvent, err error) error {
	logOAuth2NoAccount(e)

	var apiErr *router.ApiError
	if !errors.As(err, &apiErr) {
		apiErr = router.NewBadRequestError("Failed to authenticate.", err)
	}

	if apiErr.Data == nil {
		apiErr.Data = map[string]any{}
	}

	apiErr.Data["oauth2"] = map[string]any{
		"code":    OAuth2NoAccountCode,
		"message": "No account matches this OAuth2 identity and a new one cannot be created.",
	}

	return apiErr
}
