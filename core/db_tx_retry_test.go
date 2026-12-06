package core

import (
	"errors"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// The OnComplete callbacks (After*Error / After*Success hooks) must see only
// the final outcome of a transaction that the database aborted and the loop
// retried, never the error of an attempt that is run again.
func TestRunInTransactionRetryingAfterFuncs(t *testing.T) {
	app := NewBaseApp(BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ResetBootstrapState()

	db, ok := app.NonconcurrentDB().Unwrap().(*dbx.DB)
	if !ok {
		t.Fatal("expected a *dbx.DB")
	}

	errRetryable := errors.New("fake retryable")
	isRetryable := func(err error) bool { return errors.Is(err, errRetryable) }

	prevBackoff := txBackoff
	txBackoff = func(int) time.Duration { return 0 }
	defer func() { txBackoff = prevBackoff }()

	run := func(retry bool, failFirst int) (bodyRuns int, callbackErrs []error, err error) {
		err = app.runInTransactionRetrying(db, retry, isRetryable, func(txApp App) error {
			bodyRuns++
			txApp.TxInfo().OnComplete(func(txErr error) error {
				callbackErrs = append(callbackErrs, txErr)
				return nil
			})
			if bodyRuns <= failFirst {
				return errRetryable
			}
			return nil
		}, false)
		return
	}

	t.Run("retried then succeeds", func(t *testing.T) {
		runs, cbs, err := run(true, 2)
		if err != nil {
			t.Fatal(err)
		}
		if runs != 3 {
			t.Fatalf("body runs = %d, want 3", runs)
		}
		if len(cbs) != 1 || cbs[0] != nil {
			t.Fatalf("callbacks = %v, want exactly one call with a nil error", cbs)
		}
	})

	t.Run("non retryable error is reported once", func(t *testing.T) {
		runs, cbs, err := run(false, 1)
		if !errors.Is(err, errRetryable) {
			t.Fatalf("err = %v", err)
		}
		if runs != 1 || len(cbs) != 1 || !errors.Is(cbs[0], errRetryable) {
			t.Fatalf("runs=%d callbacks=%v, want one run and one error callback", runs, cbs)
		}
	})

	t.Run("attempts exhausted reports the final error once", func(t *testing.T) {
		runs, cbs, err := run(true, txMaxAttempts+5)
		if !errors.Is(err, errRetryable) {
			t.Fatalf("err = %v", err)
		}
		if runs != txMaxAttempts || len(cbs) != 1 || !errors.Is(cbs[0], errRetryable) {
			t.Fatalf("runs=%d callbacks=%d, want %d runs and one error callback", runs, len(cbs), txMaxAttempts)
		}
	})
}

type retryInsertModel struct {
	BaseModel
	Name string `db:"name"`
}

func (m *retryInsertModel) TableName() string { return "retry_insert" }

// A model built outside the body and inserted inside it must be new again on
// the next attempt, otherwise Save issues an UPDATE that matches no row and the
// transaction "succeeds" without the row.
func TestRunInTransactionRetryingRestoresNewState(t *testing.T) {
	app := NewBaseApp(BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ResetBootstrapState()

	if _, err := app.DB().NewQuery("CREATE TABLE retry_insert (id TEXT PRIMARY KEY, name TEXT)").Execute(); err != nil {
		t.Fatal(err)
	}

	prevBackoff := txBackoff
	txBackoff = func(int) time.Duration { return 0 }
	defer func() { txBackoff = prevBackoff }()

	db := app.NonconcurrentDB().Unwrap().(*dbx.DB)
	errRetryable := errors.New("fake retryable")

	m := &retryInsertModel{Name: "a"}
	m.Id = "abc"
	runs := 0
	err := app.runInTransactionRetrying(db, true, func(err error) bool { return errors.Is(err, errRetryable) }, func(txApp App) error {
		runs++
		if err := txApp.Save(m); err != nil {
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

	var n int
	if err := app.DB().NewQuery("SELECT COUNT(*) FROM retry_insert").Row(&n); err != nil {
		t.Fatal(err)
	}
	if runs != 2 || n != 1 {
		t.Fatalf("runs=%d rows=%d, want 2 runs and exactly 1 row", runs, n)
	}
}
