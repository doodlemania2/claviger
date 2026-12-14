package replica_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/doodlemania2/claviger/tools/replica"
)

// fakeDriver is a database/sql driver that records the statements it is asked
// to run, so the SQL helpers can be checked without a PostgreSQL server.
type fakeDriver struct {
	mu   sync.Mutex
	exec []fakeExec
	fail error
}

type fakeExec struct {
	query string
	args  []driver.NamedValue
}

func (d *fakeDriver) Open(string) (driver.Conn, error) { return &fakeConn{d: d}, nil }

type fakeConn struct{ d *fakeDriver }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (c *fakeConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()

	c.d.exec = append(c.d.exec, fakeExec{q, args})

	if c.d.fail != nil {
		return nil, c.d.fail
	}

	return driver.RowsAffected(1), nil
}

type fakeConnector struct{ d *fakeDriver }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{d: c.d}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return c.d }

func TestRateRefundIssuesGuardedUpdate(t *testing.T) {
	d := &fakeDriver{}
	db := sql.OpenDB(fakeConnector{d})

	defer db.Close()

	if err := replica.RateRefund(context.Background(), db, "client-1"); err != nil {
		t.Fatal(err)
	}

	if len(d.exec) != 1 {
		t.Fatalf("ran %d statements", len(d.exec))
	}

	q := d.exec[0].query
	// never below zero, only a live window, only the one id
	for _, part := range []string{"UPDATE " + replica.TableRateLimits, "used = used - 1", "id = $1", "expires > $2", "used > 0"} {
		if !strings.Contains(q, part) {
			t.Errorf("statement %q is missing %q", q, part)
		}
	}

	if len(d.exec[0].args) != 2 || d.exec[0].args[0].Value != "client-1" {
		t.Errorf("args = %v", d.exec[0].args)
	}
}

func TestRateRefundReturnsTheDatabaseError(t *testing.T) {
	boom := errors.New("connection reset")
	db := sql.OpenDB(fakeConnector{&fakeDriver{fail: boom}})

	defer db.Close()

	if err := replica.RateRefund(context.Background(), db, "x"); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the driver error", err)
	}
}
