package core

import "ganigeorgiev.com/pocketbase/dbx"

// Fork-local (TDP-1047 U6): the credentials a pre-creator may have attached to
// an account whose number a text-message code proves for the first time.

// RemoveCredentialsForSMSTakeover deletes the linked OAuth2 identities, the
// passkeys and the API keys of record. Call it on a transaction app, in the
// same transaction as the save of the record itself.
func RemoveCredentialsForSMSTakeover(txApp App, record *Record) error {
	if err := txApp.DeleteAllExternalAuthsByRecord(record); err != nil {
		return err
	}

	if err := deleteWebAuthnForSMSTakeover(txApp, record); err != nil {
		return err
	}

	return deleteAPIKeysForSMSTakeover(txApp, record)
}

func deleteWebAuthnForSMSTakeover(txApp App, record *Record) error {
	return deleteOwnedRowsForSMSTakeover(txApp, CollectionNameWebAuthnCredentials, record)
}

func deleteAPIKeysForSMSTakeover(txApp App, record *Record) error {
	return deleteOwnedRowsForSMSTakeover(txApp, CollectionNameAPIKeys, record)
}

func deleteOwnedRowsForSMSTakeover(txApp App, collection string, record *Record) error {
	rows, err := txApp.FindAllRecords(collection, dbx.HashExp{"collectionRef": record.Collection().Id, "recordRef": record.Id})
	if err != nil {
		return err
	}

	for _, row := range rows {
		if err := txApp.Delete(row); err != nil {
			return err
		}
	}

	return nil
}
