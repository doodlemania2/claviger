package apis

import (
	"errors"
	"net/http"
	"slices"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"ganigeorgiev.com/pocketbase/ozzo-validation/v4/is"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tools/routine"
)

// Fork-local: POST /api/collections/{collection}/request-password-reset-by-identity
// {"identity": "..."}
//
// request-password-reset takes an email address only. People who sign in with
// a username often do not know which address their account has (or whether it
// has one). This takes the value they sign in with, looked up in the
// collection's password identity fields like auth-with-password, and sends the
// ordinary reset email to the account's address, through the same hook and the
// same resend throttle.
//
// The answer is always 204: it does not say whether the account exists or has
// an email address. An account without an address gets nothing; someone who
// manages the account has to set a password for it.
func recordRequestPasswordResetByIdentity(e *core.RequestEvent) error {
	collection, err := findAuthCollection(e)
	if err != nil {
		return err
	}

	if !collection.PasswordAuth.Enabled {
		return e.BadRequestError("The collection is not configured to allow password authentication.", nil)
	}

	form := struct {
		Identity string `form:"identity" json:"identity"`
	}{}
	if err = e.BindBody(&form); err != nil {
		return firstApiError(err, e.BadRequestError("An error occurred while loading the submitted data.", err))
	}
	if err = validation.Validate(form.Identity, validation.Required, validation.Length(1, 255)); err != nil {
		return e.BadRequestError("An error occurred while validating the submitted data.", validation.Errors{"identity": err})
	}

	record := findRecordByAnyIdentity(e.App, collection, form.Identity)
	if record == nil || record.Email() == "" {
		// eagerly write 204 response as a very basic measure against enumeration
		e.NoContent(http.StatusNoContent)
		return errors.New("no account with an email address for that identity")
	}

	if silentlyRefuseBanned(e, record) {
		return errors.New("the account is banned")
	}

	resendKey := getPasswordResetResendKey(record)
	if e.App.Store().Has(resendKey) {
		e.NoContent(http.StatusNoContent)
		return errors.New("try again later - you've already requested a password reset email")
	}

	event := new(core.RecordRequestPasswordResetRequestEvent)
	event.RequestEvent = e
	event.Collection = collection
	event.Record = record

	return e.App.OnRecordRequestPasswordResetRequest().Trigger(event, func(e *core.RecordRequestPasswordResetRequestEvent) error {
		app := e.App
		routine.FireAndForget(func() {
			if err := mails.SendRecordPasswordReset(app, e.Record); err != nil {
				app.Logger().Error("Failed to send password reset email", "error", err)
				return
			}

			app.Store().Set(resendKey, struct{}{})
			time.AfterFunc(2*time.Minute, func() {
				app.Store().Remove(resendKey)
			})
		})

		return execAfterSuccessTx(true, e.App, func() error {
			return e.NoContent(http.StatusNoContent)
		})
	})
}

// findRecordByAnyIdentity looks the value up in the password identity fields,
// email first (as auth-with-password does), and returns the first match or nil.
func findRecordByAnyIdentity(app core.App, collection *core.Collection, identity string) *core.Record {
	fields := slices.Clone(collection.PasswordAuth.IdentityFields)
	slices.SortStableFunc(fields, func(a, b string) int {
		switch {
		case a == core.FieldNameEmail && b != core.FieldNameEmail:
			return -1
		case b == core.FieldNameEmail && a != core.FieldNameEmail:
			return 1
		}
		return 0
	})

	for _, name := range fields {
		if name == core.FieldNameEmail && is.EmailFormat.Validate(identity) != nil {
			continue
		}

		if r, err := findRecordByIdentityField(app, collection, name, identity); err == nil {
			return r
		}
	}

	return nil
}
