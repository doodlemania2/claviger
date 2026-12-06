//go:build postgres

package pgtests

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// deadlockErr mimics the driver error of a Postgres deadlock (SQLSTATE 40P01).
type deadlockErr struct{}

func (deadlockErr) Error() string    { return "deadlock detected" }
func (deadlockErr) SQLState() string { return "40P01" }

// A batch whose first attempts are aborted by the database (#177) must be run
// again by the transaction retry loop instead of failing with a 400.
func TestBatchRetriesRetryableErrors(t *testing.T) {
	app := newApp(t)
	if d := dialect.Of(app.DB()); !d.Retries() || !d.IsRetryable(deadlockErr{}) {
		t.Skipf("known_gap(%s): the dialect does not retry a 40P01 transaction (Postgres-only retry, #177)", testEngine(t))
	}
	seedRecords(t, app)
	enableBatchAndNoCaseEmail(t, app)

	var attempts atomic.Int32
	failFirst := int32(2)
	app.OnRecordCreate("posts").BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Id != "pos0000000retry" {
			return e.Next()
		}
		if attempts.Add(1) <= failFirst {
			return deadlockErr{}
		}
		return e.Next()
	})

	client := newAPIClient(t, app)
	body := map[string]any{"requests": []map[string]any{
		{"method": "POST", "url": "/api/collections/posts/records", "body": map[string]any{"id": "pos0000000retry", "title": "retried", "views": 1}},
	}}

	res := client.do("POST", "/api/batch", "super", body)
	if res.Status != 200 {
		t.Fatalf("status = %d, want 200: %s", res.Status, brief(res.Body))
	}
	if got := attempts.Load(); got != failFirst+1 {
		t.Fatalf("attempts = %d, want %d", got, failFirst+1)
	}
	if _, err := app.FindRecordById("posts", "pos0000000retry"); err != nil {
		t.Fatalf("record of the retried batch not found: %v", err)
	}

	// a non retryable error is reported at once, with no retry
	var badRuns atomic.Int32
	app.OnRecordCreate("posts").BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Id == "pos000000000bad" {
			badRuns.Add(1)
			return errors.New("not retryable")
		}
		return e.Next()
	})
	res = client.do("POST", "/api/batch", "super", map[string]any{"requests": []map[string]any{
		{"method": "POST", "url": "/api/collections/posts/records", "body": map[string]any{"id": "pos000000000bad", "title": "bad", "views": 1}},
	}})
	if res.Status != 400 {
		t.Fatalf("status = %d, want 400: %s", res.Status, brief(res.Body))
	}
	if got := badRuns.Load(); got != 1 {
		t.Fatalf("a non retryable error must run once, got %d", got)
	}
}
