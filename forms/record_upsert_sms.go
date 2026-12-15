package forms

import (
	"net/http"

	"ganigeorgiev.com/pocketbase/dbx"
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// GrantPhoneChange lets this form change the phone number of an account that
// has one, without manage access: the request was made with an API key that
// holds the "phone:<collection>" scope, and the route already checked that its
// body is the phone field alone. The verified flag is still not writable, and
// still goes false (see lockSMSVerifiedField).
func (form *RecordUpsert) GrantPhoneChange() {
	form.phoneChangeGranted = true
}

// lockSMSVerifiedField (M7): the text-message verified flag is proof the
// server collected (a code sent to that number), so without manage access a
// save can neither set it nor keep it across a number change. A phone-key
// change is the exception to "keep it false": the flag keeps its stored value
// here and the model hook (clearSMSOTPVerifiedOnChange) clears it, because
// that hook only records the account's proof row when it is the one clearing
// a verified flag, and the proof row is what makes the first code on the new
// number a normal sign-in instead of a pre-created-account takeover.
func (form *RecordUpsert) lockSMSVerifiedField() {
	c := form.record.Collection().SMSOTP
	if c.VerifiedField == "" || form.HasManageAccess() {
		return
	}

	original := form.record.Original()
	changed := c.PhoneField != "" && original.GetString(c.PhoneField) != form.record.GetString(c.PhoneField)

	keep := !form.record.IsNew() && original.GetBool(c.VerifiedField)
	if keep && changed && !form.phoneChangeGranted {
		keep = false
	}

	form.record.Set(c.VerifiedField, keep)
}

// Fork-local (TDP-1047 U6): once the phone number of an account is set, its
// owner cannot change or clear it. A number they proved by code could
// otherwise be swapped for the number of someone else (who then signs in on
// the account), which defeats the pre-hijacking protection of the first
// proof. A manager (a superuser, or a request that passes the collection's
// manage rule) can; setting the number of an account that has none stays open.
func (form *RecordUpsert) checkSMSPhoneLocked() error {
	c := form.record.Collection().SMSOTP

	if !c.Enabled || c.PhoneField == "" || form.record.IsNew() || form.HasManageAccess() || form.phoneChangeGranted {
		return nil
	}

	original := form.record.Original().GetString(c.PhoneField)
	if original == "" || original == form.record.GetString(c.PhoneField) {
		return nil
	}

	return validation.Errors{
		c.PhoneField: validation.NewError("validation_sms_phone_locked", "The phone number cannot be changed here."),
	}
}

// needsStaleGuard reports whether Submit must check that the
// stored account is the one the form loaded: a non-manager update of an
// account of a collection that signs in by text message. Such an update writes
// every column of the record it loaded, so one that loaded the account before
// the owner of the number took it over (a new password hash, token key and
// email) would write the pre-creator's old values back, and the proof row
// would then make that permanent.
func (form *RecordUpsert) needsStaleGuard() bool {
	col := form.record.Collection()

	return col.IsAuth() && col.SMSOTP.Enabled && !form.record.IsNew() && !form.HasManageAccess()
}

// saveUnlessStale saves the record in a transaction that first re-reads the
// stored token key (after locking the row with a no-op write, which works on
// every engine) and refuses with a 409 when it is not the one the form loaded.
// Every takeover refreshes the token key, so a changed key means the account
// changed under the form.
func (form *RecordUpsert) saveUnlessStale() error {
	return form.app.RunInTransaction(func(txApp core.App) error {
		// a write that changes nothing takes the row lock on every engine
		// (SELECT ... FOR UPDATE is PostgreSQL and MySQL only), so the read
		// below sees the committed state of a takeover that held the row
		table := form.record.Collection().Name
		if _, err := txApp.DB().NewQuery("UPDATE {{" + table + "}} SET [[" + core.FieldNameTokenKey +
			"]] = [[" + core.FieldNameTokenKey + "]] WHERE [[id]] = {:id}").
			Bind(dbx.Params{"id": form.record.Id}).Execute(); err != nil {
			return err
		}

		query := "SELECT [[" + core.FieldNameTokenKey + "]] FROM {{" + table + "}} WHERE [[id]] = {:id}"

		var stored string
		if err := txApp.DB().NewQuery(query).Bind(dbx.Params{"id": form.record.Id}).Row(&stored); err != nil {
			return err
		}

		if stored != form.record.Original().GetString(core.FieldNameTokenKey) {
			return router.NewApiError(http.StatusConflict,
				"The account was changed while you were editing it. Reload it and try again.", nil)
		}

		// a retried attempt starts from what the previous one left in memory:
		// the flag the model hook cleared. Put the stored value back so every
		// attempt lets the hook clear it and write the account's proof row.
		if c := form.record.Collection().SMSOTP; form.phoneChangeGranted && c.VerifiedField != "" {
			form.record.Set(c.VerifiedField, form.record.Original().GetBool(c.VerifiedField))
		}

		return txApp.Save(form.record)
	})
}
