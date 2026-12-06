package core

import (
	"errors"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

type sqlStateTxErr struct{ code string }

func (e sqlStateTxErr) Error() string    { return "aborted" }
func (e sqlStateTxErr) SQLState() string { return e.code }

// unknownBuilder is a dbx.Builder that is neither a *dbx.DB nor a *dbx.Tx.
type unknownBuilder struct{ dbx.Builder }

func (b unknownBuilder) Unwrap() dbx.Builder { return b }

func newTxTestApp(t *testing.T) *BaseApp {
	t.Helper()

	app := NewBaseApp(BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = app.ResetBootstrapState() })

	return app
}

// A server dialect (here the one for the "pgx" driver name, on the same SQLite
// connection) retries a transaction the server aborted with SQLSTATE 40001 and
// gives up on any other error.
func TestRunInTransactionRetriesWhenTheDialectDoes(t *testing.T) {
	app := newTxTestApp(t)

	prev := txBackoff
	txBackoff = func(int) time.Duration { return 0 }

	t.Cleanup(func() { txBackoff = prev })

	sqlDB := app.NonconcurrentDB().Unwrap().(*dbx.DB).DB()
	server := dbx.NewFromDB(sqlDB, "pgx")

	runs := 0
	err := app.runInTransaction(server, func(App) error {
		runs++
		if runs < 3 {
			return sqlStateTxErr{"40001"}
		}

		return nil
	}, false)

	if err != nil || runs != 3 {
		t.Fatalf("an aborted transaction is run again: runs=%d err=%v", runs, err)
	}

	runs = 0
	other := sqlStateTxErr{"23505"}

	if err = app.runInTransaction(server, func(App) error { runs++; return other }, false); !errors.Is(err, other) || runs != 1 {
		t.Fatalf("a unique violation is not retried: runs=%d err=%v", runs, err)
	}

	// SQLite itself never retries
	runs = 0

	if err = app.RunInTransaction(func(App) error { runs++; return sqlStateTxErr{"40001"} }); err == nil || runs != 1 {
		t.Fatalf("sqlite: runs=%d err=%v", runs, err)
	}
}

func TestRunInTransactionRefusesAnUnknownBuilder(t *testing.T) {
	app := newTxTestApp(t)

	err := app.runInTransaction(unknownBuilder{}, func(App) error {
		t.Fatal("the body must not run")

		return nil
	}, false)
	if err == nil || err.Error() != "failed to start transaction (unknown db type)" {
		t.Fatalf("err: %v", err)
	}
}

// A failing OnComplete callback is reported next to the transaction's own error.
func TestRunInTransactionJoinsTheErrorOfAnAfterFunc(t *testing.T) {
	app := newTxTestApp(t)
	db := app.NonconcurrentDB().Unwrap().(*dbx.DB)

	errAfter, errBody := errors.New("after func failed"), errors.New("body failed")

	run := func(body error) error {
		return app.runInTransactionRetrying(db, false, func(error) bool { return false }, func(txApp App) error {
			txApp.TxInfo().OnComplete(func(error) error { return errAfter })

			return body
		}, false)
	}

	if err := run(nil); !errors.Is(err, errAfter) {
		t.Fatalf("a successful body still reports the callback error: %v", err)
	}

	if err := run(errBody); !errors.Is(err, errAfter) || !errors.Is(err, errBody) {
		t.Fatalf("both errors are reported: %v", err)
	}
}

func TestTxRetryDelayGrowsAndIsCapped(t *testing.T) {
	for attempt := 1; attempt <= txMaxAttempts; attempt++ {
		base := min(time.Duration(attempt*attempt)*5*time.Millisecond, time.Second)

		for range 20 {
			if d := txRetryDelay(attempt); d < base || d > 2*base {
				t.Fatalf("attempt %d: %v outside [%v, %v]", attempt, d, base, 2*base)
			}
		}
	}

	if !isRetryableTxError(dbx.NewFromDB(nil, "pgx"), sqlStateTxErr{"40P01"}) ||
		isRetryableTxError(dbx.NewFromDB(nil, "sqlite"), sqlStateTxErr{"40001"}) {
		t.Fatal("deadlock is retryable on PostgreSQL, nothing is on SQLite")
	}
}
