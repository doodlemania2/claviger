package apis

import (
	"database/sql"
	"errors"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
)

// webauthnRegisterBeginForm carries the optional re-authentication proof for
// a passkey enrolment (M3).
type webauthnRegisterBeginForm struct {
	Password string `form:"password" json:"password"`
	TOTPCode string `form:"totpCode" json:"totpCode"`
}

const webauthnEnrolProofRateRule = "@claviger_pkenrol_proof_"

// requirePasskeyEnrolmentProof stops a stolen or left-open session from
// planting a passkey of its own. A passkey is a TOTP-exempt sign-in and the
// credential every step-up gate trusts, so adding one needs proof the bearer
// token alone does not give:
//
//   - a fresh passkey assertion always suffices;
//   - an account with an active TOTP needs a valid TOTP or backup code;
//   - an account that already has a passkey also needs its current password.
//
// The very first passkey of an account without TOTP needs nothing extra, so
// enrolment right after sign-up keeps working.
func requirePasskeyEnrolmentProof(e *core.RequestEvent, record *core.Record, hasCredentials bool) error {
	if HasFreshPasskey(e, webauthnStepUpMaxAge) {
		return nil
	}

	form := &webauthnRegisterBeginForm{}
	if e.Request.ContentLength != 0 {
		if err := e.BindBody(form); err != nil {
			return firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
		}
	}

	t, err := core.FindTOTPByRecord(e.App, record)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return e.InternalServerError("Failed to load the TOTP state.", err)
	}
	totpOn := err == nil && t != nil && t.Enabled()

	if !totpOn && !hasCredentials {
		return nil // first passkey of a plain account
	}

	if hasCredentials {
		if form.Password == "" || !record.ValidatePassword(form.Password) {
			if err := checkRateLimit(e, webauthnEnrolProofRateRule+record.Id, totpRateLimit); err != nil {
				return e.TooManyRequestsError("Too many attempts, please try again later.", nil)
			}
			return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{
				"password": validation.NewError("validation_invalid_password", "The current password is required to add another passkey."),
			})
		}
	}

	if totpOn {
		if err := checkRateLimit(e, webauthnEnrolProofRateRule+record.Id, totpRateLimit); err != nil {
			return e.TooManyRequestsError("Too many attempts, please try again later.", nil)
		}
		if form.TOTPCode == "" {
			return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{
				"totpCode": validation.NewError("validation_required", "A TOTP or backup code is required to add a passkey."),
			})
		}
		ok, err := verifySecondFactor(auditContext(e), e.App, t, form.TOTPCode, true)
		if err != nil {
			return e.InternalServerError("Failed to verify the code.", err)
		}
		if !ok {
			return e.BadRequestError("Invalid code.", validation.Errors{
				"totpCode": validation.NewError("validation_invalid_totp", "Invalid or expired code."),
			})
		}
	}

	return nil
}
