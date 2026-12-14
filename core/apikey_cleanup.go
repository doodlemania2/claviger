package core

import "ganigeorgiev.com/pocketbase/dbx"

// DeleteAPIKeysByRecord removes every API key owned by the auth record. It is
// part of the takeover clean-up for an unverified account: a key minted while
// the account was unverified belongs to whoever pre-registered it, so it must
// not keep working once the address is proven by someone else. The app's
// context is kept so the deletes carry the audit actor.
func DeleteAPIKeysByRecord(app App, record *Record) error {
	rows, err := app.FindAllRecords(CollectionNameAPIKeys, dbx.HashExp{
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
