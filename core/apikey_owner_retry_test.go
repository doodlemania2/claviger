package core

import (
	"errors"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (key hardening): the owner hooks walk the rest of the hook chain
// inside a transaction. A hook chain can be walked once, so a server dialect
// that runs the body again after a retryable abort would skip the record write
// and still revoke the keys. The second run must fail the save instead.

func newOwnerRetryApp(t *testing.T) (*BaseApp, *Record, *Record) {
	t.Helper()

	app := newTxTestApp(t)

	users := NewAuthCollection("clvretryusers")
	if err := app.Save(users); err != nil {
		t.Fatal(err)
	}

	owner := NewRecord(users)
	owner.SetEmail("owner@example.com")
	owner.SetPassword("1234567890")

	if err := app.Save(owner); err != nil {
		t.Fatal(err)
	}

	keys, err := app.FindCachedCollectionByNameOrId(CollectionNameAPIKeys)
	if err != nil {
		t.Fatal(err)
	}

	row := NewRecord(keys)
	row.Set("collectionRef", users.Id)
	row.Set("recordRef", owner.Id)
	row.Set("name", "owned")
	row.Set("prefix", "retrypfx")
	row.Set("secretHash", "x")
	row.Set("scopes", []string{APIKeyScopeAll})

	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}

	// the same SQLite connection, with the transaction rules of a server dialect
	sqlDB := app.NonconcurrentDB().Unwrap().(*dbx.DB).DB()
	app.nonconcurrentDB = dbx.NewFromDB(sqlDB, "pgx")

	prev := txBackoff
	txBackoff = func(int) time.Duration { return 0 }

	t.Cleanup(func() { txBackoff = prev })

	return app, owner, row
}

func ownerRetryState(t *testing.T, app *BaseApp, owner, row *Record) (tokenKey string, revoked bool) {
	t.Helper()

	freshOwner, err := app.FindRecordById(owner.Collection().Id, owner.Id)
	if err != nil {
		t.Fatal(err)
	}

	freshRow, err := app.FindRecordById(CollectionNameAPIKeys, row.Id)
	if err != nil {
		t.Fatal(err)
	}

	return freshOwner.TokenKey(), freshRow.GetBool("revoked")
}

func TestAPIKeyOwnerUpdateFailsClosedWhenTheTransactionIsRetried(t *testing.T) {
	app, owner, row := newOwnerRetryApp(t)
	oldKey, _ := ownerRetryState(t, app, owner, row)

	failures := 1

	// runs inside the owner hook, after the record write
	app.OnRecordUpdateExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__testAbortAfterWrite__",
		Priority: 100,
		Func: func(e *RecordEvent) error {
			if err := e.Next(); err != nil {
				return err
			}
			if failures > 0 {
				failures--
				return sqlStateTxErr{"40001"}
			}

			return nil
		},
	})

	owner.SetPassword("0987654321")
	if err := app.Save(owner); err == nil {
		t.Fatal("a retried owner transaction must fail the save, not skip the write")
	}

	if key, revoked := ownerRetryState(t, app, owner, row); key != oldKey || revoked {
		t.Fatalf("the failed save left a trace: tokenKeyChanged=%v revoked=%v", key != oldKey, revoked)
	}
}

func TestAPIKeyOwnerDeleteFailsClosedWhenTheTransactionIsRetried(t *testing.T) {
	app, owner, row := newOwnerRetryApp(t)

	failures := 1

	app.OnRecordDeleteExecute().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__testAbortAfterDelete__",
		Priority: 100,
		Func: func(e *RecordEvent) error {
			if err := e.Next(); err != nil {
				return err
			}
			if failures > 0 {
				failures--
				return sqlStateTxErr{"40001"}
			}

			return nil
		},
	})

	err := app.Delete(owner)
	if err == nil || errors.Is(err, sqlStateTxErr{"40001"}) {
		t.Fatalf("a retried delete must fail with a plain error, got %v", err)
	}

	if _, err := app.FindRecordById(owner.Collection().Id, owner.Id); err != nil {
		t.Fatalf("the owner must still exist: %v", err)
	}

	if _, err := app.FindRecordById(CollectionNameAPIKeys, row.Id); err != nil {
		t.Fatalf("the key must still exist: %v", err)
	}
}

// the normal path, through the same server dialect, still revokes
func TestAPIKeyOwnerUpdateStillRevokesOnAServerDialect(t *testing.T) {
	app, owner, row := newOwnerRetryApp(t)
	oldKey, _ := ownerRetryState(t, app, owner, row)

	owner.SetPassword("0987654321")
	if err := app.Save(owner); err != nil {
		t.Fatal(err)
	}

	if key, revoked := ownerRetryState(t, app, owner, row); key == oldKey || !revoked {
		t.Fatalf("tokenKeyChanged=%v revoked=%v, want both true", key != oldKey, revoked)
	}
}
