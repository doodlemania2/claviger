package apis

import (
	"errors"
	"net/http"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit 2, A2-12): the first proof of an address or a
// number by somebody who is not signed in. The rule is in core/first_proof.go.

const (
	firstProofCode          = "first_proof_other_owner"
	firstProofSignInCode    = "first_proof_sign_in_again"
	firstProofEmailReleased = "This address was never confirmed on the account that had it, so it has been removed from that account. " +
		"Sign in with the phone number of the account, or sign up with this address."
	firstProofEmailKept = "This address belongs to an account that signs in with a confirmed phone number. " +
		"Sign in with the phone number, or ask for help."
	firstProofPhoneReleased = "This number was never confirmed on the account that had it, so it has been removed from that account. " +
		"Sign in another way and add it again, or ask for a new code to sign up with it."
	firstProofPhoneKept = "This number is not confirmed on its account. Sign in another way, then confirm the number."
	firstProofFresh     = "Sign in again, then confirm the number within 5 minutes."
)

// refuseClaimedEmail is called when the request proved the address of an
// unverified account. It returns nil when that may take the account over (or
// the request is signed in to it), else the answer for the client.
func refuseClaimedEmail(e *core.RequestEvent, record *core.Record) error {
	if authIsRecord(e.Auth, record) {
		return nil
	}

	released, err := core.ReleaseClaimedEmail(e.App.WithContext(auditContext(e)), record)
	switch {
	case errors.Is(err, core.ErrIdentifierRequired):
		return e.BadRequestError(firstProofEmailKept, firstProofError("email", firstProofEmailKept))
	case err != nil:
		return e.InternalServerError("Failed to check the account.", err)
	case released:
		return e.BadRequestError(firstProofEmailReleased, firstProofError("email", firstProofEmailReleased))
	}

	return nil
}

// smsFirstProof decides what the first proof of the number of record does.
// takeOver is true when the number's owner takes the account over; an error is
// the answer for the client. Neither means: only mark the number proved, as for a
// number that was proved before.
func smsFirstProof(e *core.RequestEvent, record *core.Record, provedBefore bool) (takeOver bool, err error) {
	if provedBefore {
		return false, nil
	}

	if authIsRecord(e.Auth, record) {
		// confirming a number adds a way to sign in, so a session alone, which
		// may be stolen, is not enough (as for a new passkey)
		if HasFreshPasskey(e, webauthnStepUpMaxAge) || enrolSignInFresh(e) {
			return false, nil
		}

		return false, e.Error(http.StatusForbidden, firstProofFresh, validation.Errors{
			"session": validation.NewError(firstProofSignInCode, firstProofFresh),
		})
	}

	owned, err := core.HasProvedEmail(e.App, record)
	if err != nil {
		return false, e.InternalServerError("Failed to check the account.", err)
	}
	if !owned {
		return true, nil
	}

	released, err := core.ReleaseClaimedPhone(e.App.WithContext(auditContext(e)), record)
	if err != nil {
		return false, e.InternalServerError("Failed to check the account.", err)
	}

	msg := firstProofPhoneKept
	if released {
		msg = firstProofPhoneReleased
	}

	return false, e.BadRequestError(msg, firstProofError("phone", msg))
}

func firstProofError(field, msg string) validation.Errors {
	return validation.Errors{field: validation.NewError(firstProofCode, msg)}
}
