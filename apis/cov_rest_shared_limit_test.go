package apis_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/tools/replica"
)

// fakeSharedDB is a database/sql driver that records the statements run on it.
// It cannot answer queries, so the shared counter is "unavailable" and the
// limiter counts locally, while refunds (an UPDATE) can succeed or fail on cue.
type fakeSharedDB struct {
	mu       sync.Mutex
	execs    []string
	failExec error
}

func (d *fakeSharedDB) Open(string) (driver.Conn, error) { return &fakeSharedConn{d}, nil }

type fakeSharedConn struct{ d *fakeSharedDB }

func (c *fakeSharedConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no queries") }
func (c *fakeSharedConn) Close() error                        { return nil }
func (c *fakeSharedConn) Begin() (driver.Tx, error)           { return nil, errors.New("no transactions") }

func (c *fakeSharedConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()

	c.d.execs = append(c.d.execs, q)

	if c.d.failExec != nil {
		return nil, c.d.failExec
	}

	return driver.RowsAffected(1), nil
}

type fakeSharedConnector struct{ d *fakeSharedDB }

func (c fakeSharedConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeSharedConn{c.d}, nil
}
func (c fakeSharedConnector) Driver() driver.Driver { return c.d }

func newFakeBus(t *testing.T, d *fakeSharedDB) *replica.Bus {
	t.Helper()

	db := sql.OpenDB(fakeSharedConnector{d})
	t.Cleanup(func() { _ = db.Close() })

	bus, err := replica.New(replica.Options{URL: "postgres://unused", DB: db})
	if err != nil {
		t.Fatal(err)
	}

	return bus
}

func TestSharedRateLimitRefund(t *testing.T) {
	app := covApp(t)

	t.Run("a refund the database took does not also refund the local counter", func(t *testing.T) {
		d := &fakeSharedDB{}
		l := apis.NewRateLimiterForTest(app, newFakeBus(t, d), "auth-shared", 2, 60)

		if !l.Allow("k") { // the shared counter cannot be read: counted here
			t.Fatal("first request refused")
		}

		l.Refund("k")

		if len(d.execs) != 1 || !strings.Contains(d.execs[0], replica.TableRateLimits) {
			t.Fatalf("the refund must go to the shared table, ran %v", d.execs)
		}

		if !l.Allow("k") {
			t.Fatal("second request refused")
		}

		if l.Allow("k") {
			t.Fatal("the shared refund must not have refunded the local counter")
		}
	})

	t.Run("a refund the database refused falls back to the local counter", func(t *testing.T) {
		d := &fakeSharedDB{failExec: errors.New("connection reset")}
		l := apis.NewRateLimiterForTest(app, newFakeBus(t, d), "auth-shared-fail", 2, 60)

		l.Allow("k")
		l.Refund("k")

		if len(d.execs) != 1 {
			t.Fatalf("the refund was not attempted: %v", d.execs)
		}

		first, second := l.Allow("k"), l.Allow("k")
		if !first || !second {
			t.Fatal("the local counter must have been refunded")
		}

		if l.Allow("k") {
			t.Fatal("the budget must be 2")
		}
	})

	t.Run("a limiter that guards nothing credential-like stays local", func(t *testing.T) {
		d := &fakeSharedDB{}
		l := apis.NewRateLimiterForTest(app, nil, "plain", 2, 60)

		l.Allow("k")
		l.Refund("k")

		if len(d.execs) != 0 {
			t.Fatalf("a local limiter must not touch the database: %v", d.execs)
		}

		first, second, third := l.Allow("k"), l.Allow("k"), l.Allow("k")
		if !first || !second || third {
			t.Fatal("the refund must have restored one request (budget 2: 1 refunded + 2 allowed, then refused)")
		}
	})
}

func TestRateClientRefundNeverExceedsTheMaximum(t *testing.T) {
	l := apis.NewRateLimiterForTest(covApp(t), nil, "plain-full", 2, 60)

	l.Allow("k")
	l.Refund("k")
	l.Refund("k") // already full: must not mint a third request
	l.Refund("k")

	allowed := 0
	for i := 0; i < 5; i++ {
		if l.Allow("k") {
			allowed++
		}
	}

	if allowed != 2 {
		t.Fatalf("budget is 2, %d were allowed", allowed)
	}
}
