package core

import (
	"errors"
	"slices"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

func retryTestApp(t *testing.T) (*BaseApp, *dbx.DB) {
	t.Helper()

	app := NewBaseApp(BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

	prev := txBackoff
	txBackoff = func(int) time.Duration { return 0 }
	t.Cleanup(func() { txBackoff = prev })

	return app, app.NonconcurrentDB().Unwrap().(*dbx.DB)
}

// A retried attempt drops the After*Error hooks, so the collections cache
// (reloaded inside the outer transaction with uncommitted state) must be
// restored by the rollback callback, or the next attempt skips the ALTER TABLE.
func TestRetriedCollectionUpdateRestoresCache(t *testing.T) {
	app, db := retryTestApp(t)
	errRetryable := errors.New("fake retryable")

	c := NewBaseCollection("retried_upd")
	c.Fields.Add(&TextField{Name: "title"})
	if err := app.Save(c); err != nil {
		t.Fatal(err)
	}

	runs := 0
	err := app.runInTransactionRetrying(db, true, func(err error) bool { return errors.Is(err, errRetryable) }, func(txApp App) error {
		runs++
		col, err := txApp.FindCollectionByNameOrId("retried_upd")
		if err != nil {
			return err
		}
		col.Fields.Add(&TextField{Name: "extra"})
		if err := txApp.Save(col); err != nil {
			return err
		}
		if runs == 1 {
			return errRetryable
		}
		return nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if runs != 2 {
		t.Fatalf("expected 2 attempts, got %d", runs)
	}

	cols, _ := app.TableColumns("retried_upd")
	fresh, _ := app.FindCollectionByNameOrId("retried_upd")
	if fresh.Fields.GetByName("extra") == nil {
		t.Error("collection lost the field")
	}
	if !slices.Contains(cols, "extra") {
		t.Errorf("collection has the field but the table has no column: %v", cols)
	}
}

func TestRetriedCollectionDeleteRestoresCache(t *testing.T) {
	app, db := retryTestApp(t)
	errRetryable := errors.New("fake retryable")

	c := NewBaseCollection("retried_del")
	c.Fields.Add(&TextField{Name: "title"})
	if err := app.Save(c); err != nil {
		t.Fatal(err)
	}

	runs := 0
	var cacheMidRetry bool
	err := app.runInTransactionRetrying(db, true, func(err error) bool { return errors.Is(err, errRetryable) }, func(txApp App) error {
		runs++
		if runs == 2 {
			// the failed first attempt rolled back: the cache must know the collection again
			_, ferr := app.FindCachedCollectionByNameOrId("retried_del")
			cacheMidRetry = ferr == nil
		}
		col, err := txApp.FindCollectionByNameOrId("retried_del")
		if err != nil {
			return err
		}
		if err := txApp.Delete(col); err != nil {
			return err
		}
		if runs == 1 {
			return errRetryable
		}
		return nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !cacheMidRetry {
		t.Error("collections cache lost the collection after the rolled back delete attempt")
	}
	if _, err := app.FindCachedCollectionByNameOrId("retried_del"); err == nil {
		t.Error("collection still cached after the committed delete")
	}
}
