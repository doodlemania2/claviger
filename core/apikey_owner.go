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
//   - When the record is deleted its keys are deleted with it, and when its auth
//     collection is deleted the keys of every record of it are.
//
// Signing in, refreshing a token and using a key do not touch the token key, so
// none of them revoke anything.

// apiKeyOwnerHookPriority puts the owner hooks outside the other transaction
// wrapping hooks (the _authOrigins cleanup is at 99, the audit entry at 100).
// The outermost wrapper is the one a retrying dialect runs again, and only ours
// fails closed when it is.
const apiKeyOwnerHookPriority = 98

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

// errAPIKeyOwnerTxReplayed is returned when the transaction of an owner hook is
// run a second time. It is deliberately not a retryable database error.
var errAPIKeyOwnerTxReplayed = errors.New("the transaction was aborted by the database and cannot be replayed safely; nothing was changed, try again")

// runOwnerHookOnce runs body in a transaction with e.App set to the
// transaction's app. body walks the rest of the hook chain with e.Next(), and a
// hook chain can be walked only once. A server dialect that aborts the
// transaction (CockroachDB 40001, a deadlock) runs the body again, and the
// second run would skip the record write while still changing the keys. So a
// second run fails with a plain error: the whole save fails and rolls back.
func runOwnerHookOnce(e *RecordEvent, body func(txApp App) error) error {
	originalApp := e.App
	runs := 0

	err := originalApp.RunInTransaction(func(txApp App) error {
		runs++
		if runs > 1 {
			return errAPIKeyOwnerTxReplayed
		}

		e.App = txApp

		return body(txApp)
	})
	e.App = originalApp

	return err
}

func (app *BaseApp) registerAPIKeyOwnerHooks() {
	app.OnRecordUpdateExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__clvAPIKeyOwnerRevoke__",
		Priority: apiKeyOwnerHookPriority,
		Func: func(e *RecordEvent) error {
			if !e.Record.Collection().IsAuth() {
				return e.Next()
			}

			return runOwnerHookOnce(e, func(txApp App) error {
				// take the owner row first (as RemoveSquatterCredentials does): on
				// MySQL/MariaDB (REPEATABLE READ) the first plain read fixes the snapshot,
				// and a key a concurrent SaveForOwner committed after it would stay
				// invisible to the revoke below
				if err := lockRecordRow(txApp, e.Record); err != nil {
					return err
				}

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
		},
	})

	app.OnRecordDeleteExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__clvAPIKeyOwnerDelete__",
		Priority: apiKeyOwnerHookPriority,
		Func: func(e *RecordEvent) error {
			if !e.Record.Collection().IsAuth() {
				return e.Next()
			}

			return runOwnerHookOnce(e, func(txApp App) error {
				if err := e.Next(); err != nil {
					return err
				}

				return DeleteAPIKeysByRecord(txApp, e.Record)
			})
		},
	})

	app.registerAPIKeyCollectionDeleteHook()

	// keys of owners deleted before the hook existed: they cannot authenticate
	// (the owner lookup fails), this only removes the rows
	app.Cron().Add(apiKeyOrphanCronId, "23 3 * * *", func() {
		if err := app.DeleteOrphanAPIKeys(); err != nil {
			app.Logger().Warn("Failed to delete the API keys of deleted owners", "error", err)
		}
	})
}

// registerAPIKeyCollectionDeleteHook deletes the keys of an auth collection in the
// transaction that drops it: a collection re-imported under the same ids must not
// revive them.
func (app *BaseApp) registerAPIKeyCollectionDeleteHook() {
	app.OnCollectionDeleteExecute().Bind(&hook.Handler[*CollectionEvent]{
		Id:       "__clvAPIKeyOwnerCollectionDelete__",
		Priority: apiKeyOwnerHookPriority,
		Func: func(e *CollectionEvent) error {
			if !e.Collection.IsAuth() {
				return e.Next()
			}

			originalApp := e.App
			err := originalApp.RunInTransaction(func(txApp App) error {
				e.App = txApp

				// fork (#106): the DROP TABLE commits on MySQL, the keys have to go first
				if ddlCommits(txApp) {
					if err := deleteAPIKeysByCollection(txApp, e.Collection.Id); err != nil {
						return err
					}
					return e.Next()
				}

				if err := e.Next(); err != nil {
					return err
				}

				return deleteAPIKeysByCollection(txApp, e.Collection.Id)
			})
			e.App = originalApp

			return err
		},
	})
}

// deleteAPIKeysByCollection deletes every API key owned by a record of the collection.
func deleteAPIKeysByCollection(app App, collectionId string) error {
	rows, err := app.FindAllRecords(CollectionNameAPIKeys, dbx.HashExp{"collectionRef": collectionId})
	if err != nil {
		return err
	}

	return deleteRecords(app, rows)
}

// DeleteOrphanAPIKeys deletes the API key rows whose owner no longer exists:
// the owner record, or its whole collection, is gone.
//
// The whole job runs in one transaction, and the collections are judged by the
// database in the statement that deletes (a subquery), not by a list read
// earlier: a collection created while the job runs keeps its keys.
func (app *BaseApp) DeleteOrphanAPIKeys() error {
	return app.RunInTransaction(func(txApp App) error {
		authCollections, err := txApp.FindAllCollections(CollectionTypeAuth)
		if err != nil {
			return err
		}

		for _, c := range authCollections {
			orphans, err := txApp.FindAllRecords(CollectionNameAPIKeys,
				dbx.HashExp{"collectionRef": c.Id},
				dbx.NewExp("[[recordRef]] NOT IN (SELECT [[id]] FROM {{"+c.Name+"}})"),
			)
			if err != nil {
				return err
			}
			if err := deleteRecords(txApp, orphans); err != nil {
				return err
			}
		}

		orphans, err := txApp.FindAllRecords(CollectionNameAPIKeys,
			dbx.NewExp("[[collectionRef]] NOT IN (SELECT [[id]] FROM {{_collections}} WHERE [[type]] = {:auth})",
				dbx.Params{"auth": CollectionTypeAuth}),
		)
		if err != nil {
			return err
		}

		return deleteRecords(txApp, orphans)
	})
}

func deleteRecords(app App, rows []*Record) error {
	for _, row := range rows {
		if err := app.Delete(row); err != nil {
			return err
		}
	}

	return nil
}
