package forms

import (
	"net/http"

	"ganigeorgiev.com/pocketbase/dbx"
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// Fork-local (TDP-1047 U6): once the phone number of an account is set, its
// owner cannot change or clear it. A number they proved by code could
// otherwise be swapped for the number of someone else (who then signs in on
// the account), which defeats the pre-hijacking protection of the first
// proof. A manager (a superuser, or a request that passes the collection's
// manage rule) can; setting the number of an account that has none stays open.
func (form *RecordUpsert) checkSMSPhoneLocked() error {
	c := form.record.Collection().SMSOTP

	if !c.Enabled || c.PhoneField == "" || form.record.IsNew() || form.HasManageAccess() {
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

		return txApp.Save(form.record)
	})
}
