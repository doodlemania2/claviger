package apis

import (
	"database/sql"
	"errors"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// webauthnRegisterBeginForm carries the optional re-authentication proof for
// a passkey enrolment (M3).
type webauthnRegisterBeginForm struct {
	Password string `form:"password" json:"password"`
	TOTPCode string `form:"totpCode" json:"totpCode"`
}

const webauthnEnrolProofRateRule = "@claviger_pkenrol_proof_"

// enrolFreshSignInMaxAge is how recent a sign-in must be to count as proof of
// the person at the keyboard when the account has no passkey yet.
const enrolFreshSignInMaxAge = 5 * time.Minute

// signInAge returns how long ago the session behind the request's token was
// created, that is when the person last signed in (a token refresh keeps the
// session, so it does not make an old sign-in fresh). ok is false for a token
// with no session behind it (an API key, a token issued before sessions).
func signInAge(e *core.RequestEvent) (age time.Duration, ok bool) {
	sid := SessionIdFromRequest(e)
	if sid == "" {
		return 0, false
	}

	var sess struct {
		Created types.DateTime `db:"created"`
	}
	if err := e.App.ConcurrentDB().NewQuery(
		"SELECT [[created]] FROM {{" + core.CollectionNameSessions + "}} WHERE [[id]] = {:sid}",
	).Bind(dbx.Params{"sid": sid}).One(&sess); err != nil {
		return 0, false
	}

	return time.Since(sess.Created.Time()), true
}

// requirePasskeyEnrolmentProof stops a stolen or left-open session from
// planting a passkey of its own. A passkey is a TOTP-exempt sign-in and the
// credential every step-up gate trusts, so adding one needs proof the bearer
// token alone does not give:
//
//   - a fresh passkey assertion always suffices;
//   - an account that already has a passkey also needs its current password;
//   - the first passkey needs the current password too, unless the session is
//     a sign-in of the last five minutes (then the sign-in is the proof, which
//     is what lets a person who has just signed in add their first passkey);
//   - an account with an active TOTP needs a valid TOTP or backup code on top.
//
// Accounts that cannot prove themselves with a password (the collection has
// password sign-in off, as a passkey-only or OTP-only collection does, or the
// account never had one) are handled explicitly: the first passkey needs a
// sign-in of the last five minutes (403, "sign in again"), and a further one a
// fresh passkey (the step-up). A passkey-only account that has lost every
// passkey gets back in through the emailed passkey reset instead.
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

	passwordUsable := record.Collection().PasswordAuth.Enabled &&
		record.GetString(core.FieldNamePassword+":hash") != ""

	age, hasSession := signInAge(e)
	freshSignIn := hasSession && age <= enrolFreshSignInMaxAge && age >= -webauthnStepUpSkew

	needPassword := hasCredentials || !freshSignIn

	if needPassword && !passwordUsable {
		if hasCredentials {
			return stepUpRequiredError(e)
		}

		return e.ForbiddenError("Sign in again, then add the passkey within 5 minutes.", validation.Errors{
			"session": validation.NewError("sign_in_again", "Sign in again, then add the passkey within 5 minutes."),
		})
	}

	t, err := core.FindTOTPByRecord(e.App, record)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return e.InternalServerError("Failed to load the TOTP state.", err)
	}
	totpOn := err == nil && t != nil && t.Enabled()

	if needPassword {
		if form.Password == "" || !record.ValidatePassword(form.Password) {
			if form.Password != "" {
				if err := checkRateLimit(e, webauthnEnrolProofRateRule+record.Id, totpRateLimit); err != nil {
					return e.TooManyRequestsError("Too many attempts, please try again later.", nil)
				}
			}
			msg := "The current password is required to add a passkey."
			if hasCredentials {
				msg = "The current password is required to add another passkey."
			}
			return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{
				"password": validation.NewError("validation_invalid_password", msg),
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
