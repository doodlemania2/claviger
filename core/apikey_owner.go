package core

import (
	"database/sql"
	"errors"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (key hardening): a key lives and dies with its owner.
//
//   - Whenever the token key of an auth record changes (a password change, an
//     email change, and every RefreshTokenKey path: sign out everywhere, a
//     takeover, the key paths that move an email or a number), every key the
//     record owns is revoked in the transaction that saves the record. If the
//     revoke fails the update fails. The rows stay for the audit trail.
//   - When the record is deleted its keys are deleted with it.
//
// Signing in, refreshing a token and using a key do not touch the token key, so
// none of them revoke anything.

const apiKeyOrphanCronId = "__clvAPIKeyOrphans__"

// RevokeAPIKeysByRecord marks every active API key owned by the auth record as
// revoked. The app's context is kept so the updates carry the audit actor.
func RevokeAPIKeysByRecord(app App, record *Record) error {
	rows, err := app.FindAllRecords(CollectionNameAPIKeys, dbx.HashExp{
		"collectionRef": record.Collection().Id,
		"recordRef":     record.Id,
		"revoked":       false,
	})
	if err != nil {
		return err
	}

	for _, row := range rows {
		row.Set("revoked", true)
		if err := app.Save(row); err != nil {
			return err
		}
	}

	return nil
}

// storedTokenKey returns the token key the database holds for the record ("" when there is none).
func storedTokenKey(app App, record *Record) (string, error) {
	var stored string
	err := app.DB().NewQuery("SELECT [[" + FieldNameTokenKey + "]] FROM {{" + record.Collection().Name + "}} WHERE [[id]] = {:id}").
		Bind(dbx.Params{"id": record.Id}).Row(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}

	return stored, err
}

func (app *BaseApp) registerAPIKeyOwnerHooks() {
	app.OnRecordUpdateExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__clvAPIKeyOwnerRevoke__",
		Priority: 99,
		Func: func(e *RecordEvent) error {
			if !e.Record.Collection().IsAuth() {
				return e.Next()
			}

			originalApp := e.App
			txErr := e.App.RunInTransaction(func(txApp App) error {
				e.App = txApp

				// read before the write: the password and email checks of the save hook
				// refresh the key before they call the next handler
				before, err := storedTokenKey(txApp, e.Record)
				if err != nil {
					return err
				}

				if err := e.Next(); err != nil {
					return err
				}

				if before == "" || e.Record.TokenKey() == before {
					return nil
				}

				return RevokeAPIKeysByRecord(txApp, e.Record)
			})
			e.App = originalApp

			return txErr
		},
	})

	app.OnRecordDeleteExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__clvAPIKeyOwnerDelete__",
		Priority: 99,
		Func: func(e *RecordEvent) error {
			if !e.Record.Collection().IsAuth() {
				return e.Next()
			}

			originalApp := e.App
			txErr := e.App.RunInTransaction(func(txApp App) error {
				e.App = txApp

				if err := e.Next(); err != nil {
					return err
				}

				return DeleteAPIKeysByRecord(txApp, e.Record)
			})
			e.App = originalApp

			return txErr
		},
	})

	// keys of owners deleted before the hook existed: they cannot authenticate
	// (the owner lookup fails), this only removes the rows
	app.Cron().Add(apiKeyOrphanCronId, "23 3 * * *", func() {
		if err := app.DeleteOrphanAPIKeys(); err != nil {
			app.Logger().Warn("Failed to delete the API keys of deleted owners", "error", err)
		}
	})
}

// DeleteOrphanAPIKeys deletes the API key rows whose owner no longer exists:
// the owner record, or its whole collection, is gone.
func (app *BaseApp) DeleteOrphanAPIKeys() error {
	authCollections, err := app.FindAllCollections(CollectionTypeAuth)
	if err != nil {
		return err
	}

	ids := make([]any, 0, len(authCollections))
	for _, c := range authCollections {
		ids = append(ids, c.Id)

		orphans, err := app.FindAllRecords(CollectionNameAPIKeys,
			dbx.HashExp{"collectionRef": c.Id},
			dbx.NewExp("[[recordRef]] NOT IN (SELECT [[id]] FROM {{"+c.Name+"}})"),
		)
		if err != nil {
			return err
		}
		if err := deleteRecords(app, orphans); err != nil {
			return err
		}
	}

	orphans, err := app.FindAllRecords(CollectionNameAPIKeys, dbx.NotIn("collectionRef", ids...))
	if err != nil {
		return err
	}

	return deleteRecords(app, orphans)
}

func deleteRecords(app App, rows []*Record) error {
	for _, row := range rows {
		if err := app.Delete(row); err != nil {
			return err
		}
	}

	return nil
}
