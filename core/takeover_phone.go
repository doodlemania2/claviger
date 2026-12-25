package core

import (
	"errors"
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

// PhoneReset says what ResetSMSPhone did.
type PhoneReset string

const (
	PhoneResetNone        PhoneReset = ""            // there was no number to sign in with
	PhoneResetRemoved     PhoneReset = "removed"     // the account has no number any more
	PhoneResetUnconfirmed PhoneReset = "unconfirmed" // the number stays, without its proof
)

// ErrPhoneNotResettable is a setting to repair, not something the person did.
var ErrPhoneNotResettable = errors.New("the phone number cannot be removed from the account, because the collection requires one, " +
	"and its smsOtp settings have no verifiedField to mark it unconfirmed")

// ResetSMSPhone takes the text-message sign-in away from an account whose
// mailbox somebody else may have had (Claviger #92, sso/domain_return.go). The
// number goes or, where the collection cannot hold an account without one, stays
// without its verified flag and proof: a code on it is refused then, as long as
// the account has a proved address, until the signed-in owner confirms the
// number (first_proof.go).
//
// It does not spare a number that was proved long ago, because nothing tells:
// the row in _smsOtpProofs is written at the first proof ever and keeps its date
// when the number is changed and proved again.
//
// Call it in the transaction that saves record, before the save.
func ResetSMSPhone(app App, record *Record) (PhoneReset, error) {
	c := record.Collection().SMSOTP
	if !c.Enabled || c.PhoneField == "" || record.GetString(c.PhoneField) == "" {
		return PhoneResetNone, nil
	}

	out := PhoneResetRemoved

	if smsPhoneMayBeEmpty(record.Collection(), c.PhoneField) {
		ClearSquatterPhone(app, record)
	} else {
		if c.VerifiedField == "" { // stored before it was required: a code always signs in
			return PhoneResetNone, ErrPhoneNotResettable
		}

		record.Set(c.VerifiedField, false)

		out = PhoneResetUnconfirmed
	}

	return out, DeleteSMSNumberProof(app, record)
}
