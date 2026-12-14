package core

import "ganigeorgiev.com/pocketbase/dbx"

// DeleteWebAuthnCredentialsByRecord removes every passkey enrolled on the
// auth record. It is part of the takeover clean-up for an unverified account:
// when its address is later proven by someone else (SSO, OAuth2), credentials
// enrolled while it was unverified belong to whoever pre-registered it, so
// they must not survive next to the new owner's sign-in. The app's context
// is kept so the deletes carry the audit actor.
func DeleteWebAuthnCredentialsByRecord(app App, record *Record) error {
	rows, err := app.FindAllRecords(CollectionNameWebAuthnCredentials, dbx.HashExp{
		"collectionRef": record.Collection().Id,
		"recordRef":     record.Id,
	})
	if err != nil {
		return err
	}

	for _, row := range rows {
		if err := app.Delete(row); err != nil {
			return err
		}
	}

	return nil
}
