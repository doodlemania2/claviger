package apis

import (
	"errors"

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

func markOAuth2NoAccount(err error) error {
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
