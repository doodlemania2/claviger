package core

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// txMaxAttempts is how many times a transaction that the database aborted
// with a retryable error (CockroachDB 40001, MySQL deadlock) is run.
const txMaxAttempts = 20

// txBackoff returns the pause before the next attempt (a variable so tests can skip the wait).
var txBackoff = txRetryDelay

func txRetryDelay(attempt int) time.Duration {
	base := min(time.Duration(attempt*attempt)*5*time.Millisecond, time.Second)
	return base + time.Duration(rand.Int64N(int64(base)+1))
}

func isRetryableTxError(db dbx.Builder, err error) bool {
	return dialect.Of(db).IsRetryable(err)
}

// RunInTransaction wraps fn into a transaction for the regular app database.
//
// It is safe to nest RunInTransaction calls as long as you use the callback's txApp.
func (app *BaseApp) RunInTransaction(fn func(txApp App) error) error {
	return app.runInTransaction(app.NonconcurrentDB(), fn, false)
}

// AuxRunInTransaction wraps fn into a transaction for the auxiliary app database.
//
// It is safe to nest RunInTransaction calls as long as you use the callback's txApp.
func (app *BaseApp) AuxRunInTransaction(fn func(txApp App) error) error {
	return app.runInTransaction(app.AuxNonconcurrentDB(), fn, true)
}

func (app *BaseApp) runInTransaction(db dbx.Builder, fn func(txApp App) error, isForAuxDB bool) error {
	switch txOrDB := db.Unwrap().(type) {
	case *dbx.Tx:
		// run as part of the already existing transaction
		return fn(app)
	case *dbx.DB:
		// fork (#106): CockroachDB, PostgreSQL and MySQL abort a transaction
		// that conflicts with another one and expect the client to run it again.
		return app.runInTransactionRetrying(txOrDB, dialect.Of(txOrDB).Retries(), func(err error) bool {
			return isRetryableTxError(txOrDB, err)
		}, fn, isForAuxDB)
	default:
		return errors.New("failed to start transaction (unknown db type)")
	}
}

// runInTransactionRetrying runs fn in a transaction and, when retry is true and
// isRetryable accepts the error, runs it again up to txMaxAttempts times.
//
// The body of fn can therefore run more than once: it must not do outside
// effects (mail, webhooks, captcha, counters). The OnComplete callbacks (the
// After*Error and After*Success model hooks) run once, for the final outcome
// only; those of an attempt that is about to be retried are dropped. The
// OnRollback callbacks (model state restoration, such as MarkAsNew after an
// insert that was rolled back) are different: they run for every failed
// attempt, retried or final, because the next attempt starts from that state.
func (app *BaseApp) runInTransactionRetrying(
	db *dbx.DB,
	retry bool,
	isRetryable func(error) bool,
	fn func(txApp App) error,
	isForAuxDB bool,
) error {
	for attempt := 1; ; attempt++ {
		var txApp *BaseApp
		txErr := db.TransactionalContext(app.Context(), nil, func(tx *dbx.Tx) error {
			txApp = app.createTxApp(tx, isForAuxDB)
			return fn(txApp)
		})

		if txErr != nil && retry && attempt < txMaxAttempts && isRetryable(txErr) {
			// another attempt follows: the failed one has no outcome to report
			if txApp != nil && txApp.txInfo != nil {
				txApp.txInfo.discardAfterFuncs()
			}
			time.Sleep(txBackoff(attempt))
			continue
		}

		// execute all after event calls on transaction complete
		var afterFuncErr error
		if txApp != nil && txApp.txInfo != nil {
			afterFuncErr = txApp.txInfo.runAfterFuncs(txErr)
		}

		if afterFuncErr != nil {
			return errors.Join(txErr, afterFuncErr)
		}

		return txErr
	}
}

// createTxApp shallow clones the current app and assigns a new tx state.
func (app *BaseApp) createTxApp(tx *dbx.Tx, isForAuxDB bool) *BaseApp {
	clone := *app

	if isForAuxDB {
		clone.auxConcurrentDB = &contextDBBuilder{tx, app.Context()}
		clone.auxNonconcurrentDB = clone.auxConcurrentDB
	} else {
		clone.concurrentDB = &contextDBBuilder{tx, app.Context()}
		clone.nonconcurrentDB = clone.concurrentDB
	}

	clone.txInfo = &TxAppInfo{
		parent:     app,
		isForAuxDB: isForAuxDB,
	}

	return &clone
}

// TxAppInfo represents an active transaction context associated to an existing app instance.
type TxAppInfo struct {
	parent        *BaseApp
	afterFuncs    []func(txErr error) error
	rollbackFuncs []func()
	mu            sync.Mutex
	isForAuxDB    bool
}

// OnComplete registers the provided callback that will be invoked
// once the related transaction ends (either completes successfully or rollbacked with an error).
//
// The callback receives the transaction error (if any) as its argument.
// Any additional errors returned by the OnComplete callbacks will be
// joined together with txErr when returning the final transaction result.
func (a *TxAppInfo) OnComplete(fn func(txErr error) error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.afterFuncs = append(a.afterFuncs, fn)
}

// OnRollback registers a state restoration callback (no outcome hooks, no
// outside effects) that runs whenever the transaction attempt fails, whether
// or not the attempt is retried. It is not run on success.
func (a *TxAppInfo) OnRollback(fn func()) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.rollbackFuncs = append(a.rollbackFuncs, fn)
}

// discardAfterFuncs drops the outcome callbacks of a failed attempt that is
// about to be retried (the attempt has failed); the rollback callbacks still run.
func (a *TxAppInfo) discardAfterFuncs() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.runRollbackFuncsLocked()
	a.afterFuncs = nil
}

func (a *TxAppInfo) runRollbackFuncsLocked() {
	for _, call := range a.rollbackFuncs {
		call()
	}
	a.rollbackFuncs = nil
}

// note: can be called only once because TxAppInfo is cleared
func (a *TxAppInfo) runAfterFuncs(txErr error) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	var errs []error

	if txErr != nil {
		a.runRollbackFuncsLocked()
	}
	a.rollbackFuncs = nil

	for _, call := range a.afterFuncs {
		if err := call(txErr); err != nil {
			errs = append(errs, err)
		}
	}

	a.afterFuncs = nil

	if len(errs) > 0 {
		return fmt.Errorf("transaction afterFunc errors: %w", errors.Join(errs...))
	}

	return nil
}
