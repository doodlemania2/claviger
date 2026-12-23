package apis

import (
	"net/http"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit 2, A2-1): the answer "I did not create this account"
// to a verification email. The link proves the address, but the server cannot tell
// a new user from the victim of a pre-registered account, so the person says it.

// rejectVerificationLimit holds whether or not the operator set rate limits.
var rejectVerificationLimit = core.RateLimitRule{MaxRequests: 10, Duration: 300}

// recordRejectVerification takes an unverified account over with the token of its
// verification email: everything the pre-registerer set goes, and the answer is a
// page where the owner of the address sets a sign-in of their own. The token works
// once, because the takeover replaces the token key it is signed with.
func recordRejectVerification(e *core.RequestEvent) error {
	collection, err := findAuthCollection(e)
	if err != nil {
		return err
	}

	if collection.Name == core.CollectionNameSuperusers {
		return e.BadRequestError("All superusers are verified by default.", nil)
	}

	if !allowKeyed(e, "@claviger_reject_verification", collection.Id+":"+e.RealIP(), rejectVerificationLimit) {
		return e.TooManyRequestsError("Too many attempts, please try again later.", nil)
	}

	record, err := rejectedVerificationRecord(e, collection)
	if err != nil {
		return err
	}

	if err := refuseClaimedEmail(e, record); err != nil {
		return err
	}

	if err := takeOverByRejection(e, record); err != nil {
		return firstApiError(err, e.InternalServerError("Failed to reset the account.", err))
	}

	next, err := rejectedAccountNextPage(record)
	if err != nil {
		return e.InternalServerError("Failed to create the sign-in link.", err)
	}

	e.Response.Header().Set("Cache-Control", "no-store")

	return e.JSON(http.StatusOK, map[string]any{"next": next})
}

// rejectedVerificationRecord returns the unverified account of the submitted token.
func rejectedVerificationRecord(e *core.RequestEvent, collection *core.Collection) (*core.Record, error) {
	form := &recordConfirmVerificationForm{app: e.App, collection: collection}
	if err := e.BindBody(form); err != nil {
		return nil, firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
	}
	if err := form.validate(); err != nil {
		return nil, firstApiError(err, e.BadRequestError("An error occurred while validating the submitted data.", err))
	}

	record, err := e.App.FindAuthRecordByToken(form.Token, core.TokenTypeVerification)
	if err != nil {
		return nil, e.BadRequestError("Invalid or expired verification token.", err)
	}

	// an old link must not empty an account that is in use
	if record.Verified() {
		return nil, errAlreadyConfirmed(e)
	}

	return record, nil
}

func errAlreadyConfirmed(e *core.RequestEvent) error {
	return e.BadRequestError("The account is already verified.", validation.Errors{
		"token": validation.NewError("verification_already_confirmed", "The account is already verified."),
	})
}

// takeOverByRejection does the clean-up of an emailed password reset of an
// unverified account, in one transaction. It fails with a 409 when the account
// changed hands since it was read, and with a 400 when it was confirmed.
func takeOverByRejection(e *core.RequestEvent, record *core.Record) error {
	loaded := record.Clone()

	record.SetVerified(true)
	record.SetRandomPassword()
	core.ClearSquatterPhone(e.App, record)

	return e.App.RunInTransaction(func(txApp core.App) error {
		if err := core.RequireUnchangedOwner(txApp, loaded); err != nil {
			return err
		}

		// confirming keeps the token key, so the row itself says whether a
		// confirmation came first (read after the lock above)
		stored, err := txApp.FindRecordById(record.Collection(), record.Id)
		if err != nil {
			return err
		}
		if stored.Verified() {
			return errAlreadyConfirmed(e)
		}

		actx := txApp.WithContext(auditContextAs(e, record))
		if err := actx.DeleteAllExternalAuthsByRecord(record); err != nil {
			return err
		}
		if err := actx.Save(record); err != nil {
			return err
		}

		return dropPreRegisteredSecrets(actx, record)
	})
}

// rejectedAccountNextPage returns the path of the page where the owner sets a new
// sign-in, or "" when the collection needs none (an emailed code, a provider).
func rejectedAccountNextPage(record *core.Record) (string, error) {
	switch col := record.Collection(); {
	case col.PasswordAuth.Enabled:
		token, err := record.NewPasswordResetToken()

		return "/auth/confirm-password-reset/" + token, err
	case col.WebAuthn.Enabled:
		token, err := record.NewPasskeyResetToken()

		return "/auth/confirm-passkey-reset/" + token, err
	}

	return "", nil
}
