package core

import (
	"errors"

	"ganigeorgiev.com/pocketbase/dbx"
)

// CollectionNameSMSOTPProofs holds one row per account whose number a
// text-message code has proved at least once (TDP-1047 U6). It is internal:
// no rules, written by the server only.
const CollectionNameSMSOTPProofs = "_smsOtpProofs"

// HasSMSNumberProof reports whether a code ever proved a number of the record.
func HasSMSNumberProof(app App, record *Record) (bool, error) {
	n, err := app.CountRecords(CollectionNameSMSOTPProofs, dbx.HashExp{
		"collectionRef": record.Collection().Id, "recordRef": record.Id,
	})

	return n > 0, err
}

// RecordSMSNumberProof notes that a number of the record was proved. It is
// idempotent: the unique index makes a second row impossible, and losing that
// race is not an error.
func RecordSMSNumberProof(app App, record *Record) error {
	if has, err := HasSMSNumberProof(app, record); err != nil || has {
		return err
	}

	col, err := app.FindCachedCollectionByNameOrId(CollectionNameSMSOTPProofs)
	if err != nil {
		return err
	}

	row := NewRecord(col)
	row.Set("collectionRef", record.Collection().Id)
	row.Set("recordRef", record.Id)

	if err := app.Save(row); err != nil {
		if has, herr := HasSMSNumberProof(app, record); herr == nil && has {
			return nil
		}

		return errors.Join(errors.New("sms otp proof"), err)
	}

	return nil
}

// DeleteSMSNumberProof forgets that a number of the record was ever proved.
func DeleteSMSNumberProof(app App, record *Record) error {
	_, err := app.NonconcurrentDB().Delete(CollectionNameSMSOTPProofs, dbx.HashExp{
		"collectionRef": record.Collection().Id, "recordRef": record.Id,
	}).Execute()

	return err
}
