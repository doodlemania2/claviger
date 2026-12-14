package forms

import (
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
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
