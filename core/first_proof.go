package core

import (
	"errors"

	"ganigeorgiev.com/pocketbase/dbx"
)

// Fork-local (security audit 2, A2-12): the one rule for the FIRST proof of an
// email address or a phone number by somebody who is not signed in to the
// account that carries it.
//
//   - The account has no other proved identifier: it may have been
//     pre-registered by someone else, so the prover takes it over and what was
//     attached before goes (takeover.go).
//   - The account has another proved identifier: it belongs to whoever proved
//     that one. The newly proved value was only a claim, so it comes off the
//     account and nothing else changes.
//   - The value cannot come off (a required field): the proof is refused.
//
// Linked identities, passkeys and passwords are not proved identifiers here: a
// pre-registerer has them too. See docs/sms-sign-in.md, Account pre-hijacking.

// ErrIdentifierRequired is returned when a claimed address cannot be taken off
// an account because its collection requires one.
var ErrIdentifierRequired = errors.New("the address is claimed by an account that another proved identifier owns, and cannot be removed from it")

// HasProvedPhone reports whether the account signs in by text message with a
// number that a code (or an operator) proved.
func HasProvedPhone(app App, record *Record) (bool, error) {
	c := record.Collection().SMSOTP
	if !c.Enabled || c.PhoneField == "" || record.GetString(c.PhoneField) == "" {
		return false, nil
	}

	if c.VerifiedField != "" && record.GetBool(c.VerifiedField) {
		return true, nil
	}

	return HasSMSNumberProof(app, record)
}

// ReleaseClaimedEmail is called when somebody proves the unverified address of
// record without being signed in to it. When a proved phone number owns the
// account the address is removed from it (released is true) and the caller goes
// on as if no account had the address. Otherwise it changes nothing and the
// caller may take the account over.
func ReleaseClaimedEmail(app App, record *Record) (released bool, err error) {
	if record.Verified() || record.Email() == "" {
		return false, nil
	}

	if proved, err := HasProvedPhone(app, record); err != nil || !proved {
		return false, err
	}

	if f, ok := record.Collection().Fields.GetByName(FieldNameEmail).(*EmailField); ok && f != nil && f.Required {
		return false, ErrIdentifierRequired
	}

	return emptyClaimedField(app, record, FieldNameEmail)
}

// ReleaseClaimedPhone takes a number that was never proved off an account that
// a verified address owns, and reports whether it could (a required phone
// field, or a unique index that counts empty values, keeps it).
func ReleaseClaimedPhone(app App, record *Record) (released bool, err error) {
	c := record.Collection().SMSOTP
	if !smsPhoneMayBeEmpty(record.Collection(), c.PhoneField) {
		return false, nil
	}

	return emptyClaimedField(app, record, c.PhoneField)
}

// emptyClaimedField empties field of record, unless the account changed since
// it was loaded. A record whose address was verified meanwhile is left alone.
func emptyClaimedField(app App, record *Record, field string) (bool, error) {
	err := app.RunInTransaction(func(txApp App) error {
		fresh, err := txApp.FindRecordById(record.Collection(), record.Id)
		if err != nil {
			return err
		}

		if fresh.GetString(field) != record.GetString(field) || fresh.Verified() != record.Verified() {
			return errors.New("the account changed while its address or number was being proved")
		}

		fresh.Set(field, "")

		return txApp.Save(fresh)
	})

	return err == nil, err
}

// HasProvedEmail reports whether record has a verified email address whose owner
// can get in with it. Where a text message is the only way in, a verified address
// (an import, for example) owns nothing: taking the number off the account would
// make it unreachable for everybody.
func HasProvedEmail(app App, record *Record) (bool, error) {
	if record.Email() == "" || !record.Verified() {
		return false, nil
	}

	// a password and a passkey count because an emailed link sets a new one
	col := record.Collection()
	if col.PasswordAuth.Enabled || col.OTP.Enabled || col.WebAuthn.Enabled || (col.OAuth2.Enabled && len(col.OAuth2.Providers) > 0) {
		return true, nil
	}

	return hasSSOForEmail(app, record)
}

// hasSSOForEmail reports whether an enabled single sign-on connection covers the
// domain of the address of record.
func hasSSOForEmail(app App, record *Record) (bool, error) {
	users, err := OrgUserCollection(app)
	if err != nil || users.Id != record.Collection().Id {
		return false, nil //nolint:nilerr // no organizations, so no single sign-on
	}

	domains, err := app.FindAllRecords(CollectionNameSSODomains, dbx.HashExp{
		"domain": SSOEmailDomain(record.Email()),
		"status": SSODomainVerified,
	})
	if err != nil {
		return false, err
	}

	for _, d := range domains {
		if conn, err := app.FindRecordById(CollectionNameSSOConnections, d.GetString("connection")); err == nil && conn.GetBool("enabled") {
			return true, nil
		}
	}

	return false, nil
}
