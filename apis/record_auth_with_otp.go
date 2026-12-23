package apis

import (
	"errors"
	"fmt"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
)

func recordAuthWithOTP(e *core.RequestEvent) error {
	collection, err := findAuthCollection(e)
	if err != nil {
		return err
	}

	if !collection.OTP.Enabled {
		return e.ForbiddenError("The collection is not configured to allow OTP authentication.", nil)
	}

	form := &authWithOTPForm{}
	if err = e.BindBody(form); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
	}
	if err = form.validate(); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while validating the submitted data.", err))
	}

	e.Set(core.RequestEventKeyInfoContext, core.RequestInfoContextOTP)
	beginSignIn(e, collection)

	event := new(core.RecordAuthWithOTPRequestEvent)
	event.RequestEvent = e
	event.Collection = collection

	// extra validations
	// (note: returns a generic 400 as a very basic OTPs enumeration protection)
	// ---
	event.OTP, err = e.App.FindOTPById(form.OTPId)
	if err != nil {
		return e.BadRequestError("Invalid or expired OTP", signInFault(e, err))
	}

	if event.OTP.CollectionRef() != collection.Id {
		return e.BadRequestError("Invalid or expired OTP", errors.New("the OTP is for a different collection"))
	}

	if event.OTP.HasExpired(collection.OTP.DurationTime()) {
		return e.BadRequestError("Invalid or expired OTP", errors.New("the OTP is expired"))
	}

	event.Record, err = e.App.FindRecordById(event.OTP.CollectionRef(), event.OTP.RecordRef())
	if err != nil {
		return e.BadRequestError("Invalid or expired OTP", fmt.Errorf("missing auth record: %w", signInFault(e, err)))
	}

	// since otps are usually simple digit numbers, enforce an extra rate limit rule as basic enumeration protection
	err = checkRateLimit(e, "@pb_otp_"+event.Record.Id, core.RateLimitRule{MaxRequests: 5, Duration: 180})
	if err != nil {
		return e.TooManyRequestsError("Too many attempts, please try again later with a new OTP.", nil)
	}

	if !event.OTP.ValidatePassword(form.Password) {
		return e.BadRequestError("Invalid or expired OTP", errors.New("incorrect password"))
	}
	// ---

	return e.App.OnRecordAuthWithOTPRequest().Trigger(event, func(e *core.RecordAuthWithOTPRequestEvent) error {
		otpId := e.OTP.Id
		otpSentTo := e.OTP.SentTo()

		// eagerly delete the OTP to avoid unnecessary double delete model hook calls
		// triggered by the password change below
		err := e.App.Delete(e.OTP)
		if err != nil {
			e.App.Logger().Error("Failed to delete used OTP", "error", err, "otpId", e.OTP.Id)
		}

		// update the user email verified state in case the OTP originate from an email address matching the current record one
		//
		// note: don't wait for success auth response (it could fail because of MFA) and because we already validated the OTP above
		if !e.Record.Verified() && otpSentTo != "" && e.Record.Email() == otpSentTo {
			if err := refuseClaimedEmail(e.RequestEvent, e.Record); err != nil {
				return err
			}

			e.Record.SetVerified(true)

			// the pre-registerer's sessions end here, with MFA too: a session
			// that lives on could attach a new factor after the clean-up below
			e.Record.RefreshTokenKey()

			// this is technically not required but we enforce password
			// reset on verified upgrades in case the OTP is used on its own
			// since this makes it less error prone to pre-hijacking attacks
			// (kept only when it is the second factor this sign-in asks for)
			if !otpNeedsPassword(e.RequestEvent, e.Record) {
				e.Record.SetRandomPassword()
			}

			// nor may the number the account was created with sign anybody in
			// (someone already signed in to it proves both)
			if !authIsRecord(e.Auth, e.Record) {
				core.ClearSquatterPhone(e.App, e.Record)
			}

			// the save and the clean-up of what the pre-registerer attached are
			// one transaction: a failure fails the sign-in and changes nothing
			if err := verifyOTPAccount(e, otpId); err != nil {
				e.Record.SetVerified(false)

				return e.InternalServerError("Failed to verify the account.", err)
			}
		}

		return RecordAuthResponse(e.RequestEvent, e.Record, core.MFAMethodOTP, nil)
	})
}

// otpNeedsPassword reports whether the MFA of the collection applies to record,
// so its password may be the other factor of this sign-in.
func otpNeedsPassword(e *core.RequestEvent, record *core.Record) bool {
	if !record.Collection().MFA.Enabled {
		return false
	}

	wants, _ := wantsMFA(e, record) // true on error

	return wants
}

// verifyOTPAccount saves the verified account and removes what a pre-registerer
// could have left on it: API keys, passkeys, a TOTP enrollment, organization
// memberships and recovery codes. They are the pre-registerer's own factors, so
// they go whether or not the collection asks for MFA. One transaction.
func verifyOTPAccount(e *core.RecordAuthWithOTPRequestEvent, otpId string) error {
	err := e.App.RunInTransaction(func(txApp core.App) error {
		actx := txApp.WithContext(auditContextAs(e.RequestEvent, e.Record))
		if err := actx.Save(e.Record); err != nil {
			return err
		}

		if err := core.RemoveSquatterCredentials(actx, e.Record); err != nil {
			return err
		}

		return core.RemoveSquatterMemberships(actx, e.Record)
	})
	if err != nil {
		e.App.Logger().Error("Failed to verify an account after OTP validation",
			"error", err, "otpId", otpId, "recordId", e.Record.Id)
	}

	return err
}

// -------------------------------------------------------------------

type authWithOTPForm struct {
	OTPId    string `form:"otpId" json:"otpId"`
	Password string `form:"password" json:"password"`
}

func (form *authWithOTPForm) validate() error {
	return validation.ValidateStruct(form,
		validation.Field(&form.OTPId, validation.Required, validation.Length(1, 255)),
		validation.Field(&form.Password, validation.Required, validation.Length(1, 71)),
	)
}
