package core

import (
	"strings"

	"github.com/doodlemania2/claviger/tools/dbutils"
)

// ClearSquatterPhone empties the text-message sign-in number of an account
// whose email address its real owner is proving for the first time (security
// audit 2, A2-1). The number was set before that proof, so it may be the
// pre-registerer's own: a code sent to it would sign them in to the account, or,
// as a "first proof" of the number, wipe the owner's email and password. Call
// it before the save that marks the account verified; the update hook then
// forgets the proof row of the number.
//
// A collection whose phone field is required, or whose unique index also counts
// empty values, cannot hold an account without a number. There the number stays,
// unproved, and a warning is logged: a code on it is refused, because the
// account now has a proved address (core/first_proof.go), until the signed-in
// owner confirms the number.
func ClearSquatterPhone(app App, record *Record) {
	c := record.Collection().SMSOTP
	if !c.Enabled || c.PhoneField == "" || record.GetString(c.PhoneField) == "" {
		return
	}

	if !smsPhoneMayBeEmpty(record.Collection(), c.PhoneField) {
		app.Logger().Warn("An account was taken over by its email address but keeps the unconfirmed phone number it was "+
			"created with, because the phone field cannot be empty: it signs nobody in until the owner confirms it while signed in",
			"collection", record.Collection().Name, "recordId", record.Id)

		return
	}

	record.Set(c.PhoneField, "")

	if c.VerifiedField != "" {
		record.Set(c.VerifiedField, false)
	}
}

// smsPhoneMayBeEmpty reports whether any number of accounts may have an empty
// phone field.
func smsPhoneMayBeEmpty(col *Collection, field string) bool {
	if f, ok := col.Fields.GetByName(field).(*TextField); !ok || f == nil || f.Required {
		return false
	}

	for _, idx := range col.Indexes {
		if indexIsUniqueOnColumn(idx, field) && strings.TrimSpace(dbutils.ParseIndex(idx).Where) == "" {
			return false
		}
	}

	return true
}
