package telemetry_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	_ "modernc.org/sqlite"
)

type testConnector struct {
	drv    driver.Driver
	err    error
	closed *bool
}

func (c testConnector) Connect(context.Context) (driver.Conn, error) {
	if c.err != nil {
		return nil, c.err
	}

	return c.drv.Open(":memory:")
}

func (c testConnector) Driver() driver.Driver { return c.drv }

func (c testConnector) Close() error { *c.closed = true; return nil }

func sqliteDriver(t *testing.T) driver.Driver {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	return db.Driver()
}

// Prepared statements are timed like direct ones, errors pass through and the
// inner connector is closed with the pool.
func TestWrapConnectorTimesPreparedStatements(t *testing.T) {
	tel, reader := setup(t, "")
	closed := false

	db := sql.OpenDB(tel.WrapConnector(testConnector{drv: sqliteDriver(t), closed: &closed}, "sqlite", "data"))
	db.SetMaxOpenConns(1)

	if _, err := db.Exec("CREATE TABLE t (v TEXT)"); err != nil {
		t.Fatal(err)
	}

	ins, err := db.Prepare("INSERT INTO t (v) VALUES (?)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ins.Exec("a"); err != nil {
		t.Fatal(err)
	}

	sel, err := db.Prepare("SELECT v FROM t WHERE v = ?")
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if err := sel.QueryRow("a").Scan(&got); err != nil || got != "a" {
		t.Fatalf("%q %v", got, err)
	}

	if _, err := db.Prepare("NOT SQL"); err == nil {
		t.Error("a broken statement was prepared")
	}

	ops := map[string]uint64{}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			h, ok := m.Data.(metricdata.Histogram[float64])
			if !ok {
				continue
			}
			for _, p := range h.DataPoints {
				if v, ok := p.Attributes.Value("db.operation.name"); ok {
					ops[v.AsString()] += p.Count
				}
			}
		}
	}

	if ops["insert"] != 1 || ops["select"] != 1 {
		t.Errorf("timed statements: %v", ops)
	}

	ins.Close()
	sel.Close()

	if err := db.Close(); err != nil || !closed {
		t.Errorf("closed %v, %v", closed, err)
	}

	boom := errors.New("no route")
	bad := sql.OpenDB(tel.WrapConnector(testConnector{err: boom, closed: &closed}, "mysql", "data"))
	defer bad.Close()

	if err := bad.Ping(); !errors.Is(err, boom) {
		t.Errorf("connect error: %v", err)
	}
}
