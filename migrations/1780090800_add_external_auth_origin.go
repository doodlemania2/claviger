package migrations

import (
	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: _externalAuths.origin says how a sign-in provider came to an
// account (docs/specs/erasure-provider-proof.md, "What a proof is worth").
//
//   - "signup": the provider sign-in created the account. Only that code writes it.
//   - "existing": the oldest link of an account when this migration ran. Nothing
//     told it apart from a link made later. Only this migration writes it.
//   - empty: connected later.
//
// The field is hidden, and the records API cannot write it. A second run finds
// the field and marks nothing.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameExternalAuths)
		if err != nil {
			return err
		}

		if col.Fields.GetByName(core.ExternalAuthOriginField) != nil {
			return nil
		}

		col.Fields.Add(&core.TextField{Name: core.ExternalAuthOriginField, System: true, Hidden: true, Max: 20})

		if err := txApp.Save(col); err != nil {
			return err
		}

		return markOldestExternalAuths(txApp)
	}, func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameExternalAuths)
		if err != nil || col.Fields.GetByName(core.ExternalAuthOriginField) == nil {
			return nil
		}

		col.Fields.RemoveByName(core.ExternalAuthOriginField)

		// the validator refuses to drop a system field, and this one is ours
		return txApp.SaveNoValidate(col)
	})
}

// markOldestExternalAuths compares in Go: the order of ids and dates must not
// depend on the collation of the database.
func markOldestExternalAuths(txApp core.App) error {
	type link struct {
		Id         string         `db:"id"`
		Collection string         `db:"collectionRef"`
		Record     string         `db:"recordRef"`
		Created    types.DateTime `db:"created"`
	}

	var links []link

	if err := txApp.DB().Select("id", "collectionRef", "recordRef", "created").From(core.CollectionNameExternalAuths).All(&links); err != nil {
		return err
	}

	oldest := map[[2]string]link{}

	for _, l := range links {
		account := [2]string{l.Collection, l.Record}

		first, ok := oldest[account]
		if !ok || l.Created.Before(first.Created) || (l.Created.Equal(first.Created) && l.Id < first.Id) {
			oldest[account] = l
		}
	}

	for _, l := range oldest {
		if _, err := txApp.DB().Update(core.CollectionNameExternalAuths,
			dbx.Params{core.ExternalAuthOriginField: core.ExternalAuthOriginExisting}, dbx.HashExp{"id": l.Id}).Execute(); err != nil {
			return err
		}
	}

	return nil
}
