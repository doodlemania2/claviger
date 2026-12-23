package core

import (
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// Fork-local (Claviger #92): the ways into an account that somebody may have
// left behind while they held its mailbox (sso/domain_return.go). Unlike the
// takeover of a pre-registered account (takeover.go) this keeps what is older.

// CredentialsRemoved counts what RemoveCredentialsSince deleted.
type CredentialsRemoved struct {
	Passkeys      int
	Links         int
	TOTP          int // the authenticator, with its backup codes
	RecoveryCodes int
	Phone         PhoneReset // set by ResetSMSPhone
}

// RemoveCredentialsSince deletes the passkeys, linked sign-ins and unused
// recovery codes of record that were created at or after since, and its
// authenticator when that was changed since then (enrolled again, or a backup
// code was made or used). A row without a time goes as well, and a zero since
// removes everything. The link keepProvider/keepId stays.
//
// Call it on a transaction app whose context carries the audit actor, and
// change the token key of record in the same transaction (SaveForOwner).
func RemoveCredentialsSince(app App, record *Record, since time.Time, keepProvider, keepId string) (CredentialsRemoved, error) {
	var out CredentialsRemoved

	if err := lockRecordRow(app, record); err != nil {
		return out, err
	}

	own := dbx.HashExp{"collectionRef": record.Collection().Id, "recordRef": record.Id}

	for _, s := range []struct {
		collection, timeField string
		where                 dbx.HashExp
		count                 *int
	}{
		{CollectionNameWebAuthnCredentials, "created", own, &out.Passkeys},
		{CollectionNameExternalAuths, "created", own, &out.Links},
		{CollectionNameTOTPs, "updated", own, &out.TOTP},
		{CollectionNameRecoveryCodes, "created", dbx.HashExp{"user": record.Id, "usedAt": ""}, &out.RecoveryCodes},
	} {
		rows, err := app.FindAllRecords(s.collection, s.where)
		if err != nil {
			return out, err
		}

		for _, row := range rows {
			kept := s.collection == CollectionNameExternalAuths &&
				row.GetString("provider") == keepProvider && row.GetString("providerId") == keepId

			if kept || knownBefore(row, s.timeField, since) {
				continue
			}

			if err := app.Delete(row); err != nil {
				return out, err
			}

			*s.count++
		}
	}

	return out, nil
}

// knownBefore reports whether the time in field is set and before t.
func knownBefore(row *Record, field string, t time.Time) bool {
	at := row.GetDateTime(field)

	return !at.IsZero() && at.Time().Before(t)
}
