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

// enrolFreshSignInMaxAge is how recent a sign-in must be to count as proof of
// the person at the keyboard when the account has no passkey yet.
const enrolFreshSignInMaxAge = 5 * time.Minute

// signInAge returns how long ago the session behind the request's token was
// created, that is when the person last signed in (a token refresh keeps the
// session, so it does not make an old sign-in fresh). ok is false for a token
// with no session behind it (an API key, a token issued before sessions) and
// for a session that was not made by a real sign-in: one that auth-refresh
// started for a session-less token, or whose method is unknown.
func signInAge(e *core.RequestEvent) (age time.Duration, ok bool) {
	sid := SessionIdFromRequest(e)
	if sid == "" {
		return 0, false
	}

	var sess struct {
		Created    types.DateTime `db:"created"`
		AuthMethod string         `db:"authMethod"`
	}
	if err := e.App.ConcurrentDB().NewQuery(
		"SELECT [[created]], [[authMethod]] FROM {{" + core.CollectionNameSessions + "}} WHERE [[id]] = {:sid}",
	).Bind(dbx.Params{"sid": sid}).One(&sess); err != nil {
		return 0, false
	}

	if sess.AuthMethod == core.SessionAuthMethodRefresh || sess.AuthMethod == core.SessionAuthMethodOther || sess.AuthMethod == "" {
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

	form, err := bindEnrolForm(e)
	if err != nil {
		return err
	}

	needPassword := hasCredentials || !enrolSignInFresh(e)

	if needPassword {
		if err := requireEnrolPasswordUsable(e, record, hasCredentials); err != nil {
			return err
		}
	}

	t, err := enrolActiveTOTP(e, record)
	if err != nil {
		return err
	}

	if needPassword {
		if err := checkEnrolPassword(e, record, form, hasCredentials); err != nil {
			return err
		}
	}

	if t != nil {
		return checkEnrolTOTP(e, record, t, form.TOTPCode)
	}

	return nil
}

// bindEnrolForm reads the optional proof of a passkey enrolment from the body.
func bindEnrolForm(e *core.RequestEvent) (*webauthnRegisterBeginForm, error) {
	form := &webauthnRegisterBeginForm{}

	if e.Request.ContentLength != 0 {
		if err := e.BindBody(form); err != nil {
			return nil, firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
		}
	}

	return form, nil
}

// enrolSignInFresh reports whether the session is a sign-in of the last
// enrolFreshSignInMaxAge.
func enrolSignInFresh(e *core.RequestEvent) bool {
	age, hasSession := signInAge(e)

	return hasSession && age <= enrolFreshSignInMaxAge && age >= -webauthnStepUpSkew
}

// enrolActiveTOTP returns the account's TOTP when it is enabled, else nil.
func enrolActiveTOTP(e *core.RequestEvent, record *core.Record) (*core.TOTP, error) {
	t, err := core.FindTOTPByRecord(e.App, record)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}

		return nil, e.InternalServerError("Failed to load the TOTP state.", err)
	}

	if t == nil || !t.Enabled() {
		return nil, nil
	}

	return t, nil
}

// requireEnrolPasswordUsable stops an account that cannot prove itself with a
// password (the collection has password sign-in off, or the account never had
// one) before any proof is asked for.
func requireEnrolPasswordUsable(e *core.RequestEvent, record *core.Record, hasCredentials bool) error {
	if record.Collection().PasswordAuth.Enabled && record.GetString(core.FieldNamePassword+":hash") != "" {
		return nil
	}

	if hasCredentials {
		return stepUpRequiredError(e)
	}

	return e.ForbiddenError("Sign in again, then add the passkey within 5 minutes.", validation.Errors{
		"session": validation.NewError("sign_in_again", "Sign in again, then add the passkey within 5 minutes."),
	})
}

// checkEnrolPassword verifies the current password of a passkey enrolment.
func checkEnrolPassword(e *core.RequestEvent, record *core.Record, form *webauthnRegisterBeginForm, hasCredentials bool) error {
	msg := "The current password is required to add a passkey."
	errs := validation.Errors{}
	if hasCredentials {
		// the password may not exist (accounts made by SSO, a code or SCIM
		// get a random one): a passkey is the other way in, and the
		// hosted page tries it first
		msg = "The current password is required to add another passkey, or sign in again with a passkey."
		errs["passkey"] = validation.NewError(StepUpRequiredCode, "A recent passkey verification is required.")
	}
	errs["password"] = validation.NewError("validation_invalid_password", msg)
	invalid := e.BadRequestError("An error occurred while validating the submitted data.", errs)

	if form.Password == "" {
		return invalid // nothing was guessed, so nothing is charged
	}

	// the wrong-guess budget is per account, not per address (review 4)
	attempt, err := reserveProofAttempt(e, "pkenrol", record)
	if err != nil {
		return err
	}
	if !record.ValidatePassword(form.Password) {
		return invalid
	}
	attempt.right()

	return nil
}

// checkEnrolTOTP verifies the TOTP or backup code of a passkey enrolment.
func checkEnrolTOTP(e *core.RequestEvent, record *core.Record, t *core.TOTP, code string) error {
	if code == "" {
		return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{
			"totpCode": validation.NewError("validation_required", "A TOTP or backup code is required to add a passkey."),
		})
	}

	attempt, err := reserveProofAttempt(e, "pkenrol", record)
	if err != nil {
		return err
	}
	ok, err := verifySecondFactor(auditContext(e), e.App, t, code, true)
	if err != nil {
		attempt.right() // no verdict on the code: do not charge it
		return e.InternalServerError("Failed to verify the code.", err)
	}
	if !ok {
		return e.BadRequestError("Invalid code.", validation.Errors{
			"totpCode": validation.NewError("validation_invalid_totp", "Invalid or expired code."),
		})
	}
	attempt.right()

	return nil
}
