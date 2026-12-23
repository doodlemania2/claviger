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

// externalAuthLink is a link as far as its age matters.
type externalAuthLink struct {
	Id         string         `db:"id"`
	Collection string         `db:"collectionRef"`
	Record     string         `db:"recordRef"`
	Created    types.DateTime `db:"created"`
}

func (l externalAuthLink) before(o externalAuthLink) bool {
	return l.Created.Before(o.Created) || (l.Created.Equal(o.Created) && l.Id < o.Id)
}

const externalAuthOriginBatch = 500

// markOldestExternalAuths goes through the table by id. It holds one batch, and
// the other links of the accounts in it.
func markOldestExternalAuths(txApp core.App) error {
	last := ""

	for {
		var batch []externalAuthLink

		if err := externalAuthLinks(txApp).AndWhere(dbx.NewExp("[[id]] > {:last}", dbx.Params{"last": last})).
			OrderBy("id ASC").Limit(externalAuthOriginBatch).All(&batch); err != nil {
			return err
		}

		if len(batch) == 0 {
			return nil
		}

		last = batch[len(batch)-1].Id

		if err := markOldestOfAccounts(txApp, batch); err != nil {
			return err
		}
	}
}

func externalAuthLinks(txApp core.App) *dbx.SelectQuery {
	return txApp.DB().Select("id", "collectionRef", "recordRef", "created").From(core.CollectionNameExternalAuths)
}

// markOldestOfAccounts marks the links of the batch that are the oldest of
// their account. It compares in Go: the order of ids and dates must not depend
// on the collation of the database.
func markOldestOfAccounts(txApp core.App, batch []externalAuthLink) error {
	records := map[string][]any{} // by collection, so that the query can use the index

	for _, l := range batch {
		records[l.Collection] = append(records[l.Collection], l.Record)
	}

	oldest := map[[2]string]externalAuthLink{}

	for collection, refs := range records {
		var links []externalAuthLink

		if err := externalAuthLinks(txApp).AndWhere(dbx.HashExp{"collectionRef": collection}).AndWhere(dbx.In("recordRef", refs...)).All(&links); err != nil {
			return err
		}

		for _, l := range links {
			account := [2]string{l.Collection, l.Record}

			if first, ok := oldest[account]; !ok || l.before(first) {
				oldest[account] = l
			}
		}
	}

	var ids []any

	for _, l := range batch {
		if oldest[[2]string{l.Collection, l.Record}].Id == l.Id {
			ids = append(ids, l.Id)
		}
	}

	if len(ids) == 0 {
		return nil
	}

	_, err := txApp.DB().Update(core.CollectionNameExternalAuths,
		dbx.Params{core.ExternalAuthOriginField: core.ExternalAuthOriginExisting}, dbx.In("id", ids...)).Execute()

	return err
}
