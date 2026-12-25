package telemetry

import (
	"context"
	"database/sql/driver"
	"io"
	"time"
)

// WrapConnector is [Telemetry.OpenDB] for a database that is opened with a
// connector and not with a registered driver name (issue #106). system is the
// db.system.name attribute.
//
// The MySQL and SQL Server drivers run a statement with arguments only as a
// prepared one, so here (unlike in OpenDB) the prepared statements are timed too.
func (t *Telemetry) WrapConnector(inner driver.Connector, system, namespace string) driver.Connector {
	return &wrappedConnector{Connector: inner, t: t, ns: namespace, system: system}
}

type wrappedConnector struct {
	driver.Connector
	t      *Telemetry
	ns     string
	system string
}

func (c *wrappedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &wrappedConn{tconn{Conn: conn, t: c.t, ns: c.ns, system: c.system}}, nil
}

// Close closes the inner connector if it can be (see [sql.DB.Close]).
func (c *wrappedConnector) Close() error {
	if cl, ok := c.Connector.(io.Closer); ok {
		return cl.Close()
	}
	return nil
}

type wrappedConn struct {
	tconn
}

func (c *wrappedConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	st, err := c.tconn.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}

	ec, canExec := st.(driver.StmtExecContext)
	qc, canQuery := st.(driver.StmtQueryContext)
	if !canExec || !canQuery {
		return st, nil
	}

	return &tstmt{Stmt: st, exec: ec, query: qc, c: &c.tconn, sql: q}, nil
}

// tstmt times the executions of a prepared statement.
type tstmt struct {
	driver.Stmt
	exec  driver.StmtExecContext
	query driver.StmtQueryContext
	c     *tconn
	sql   string
}

// CheckNamedValue asks the statement first and then the connection, like
// database/sql does for a statement that is not wrapped.
func (s *tstmt) CheckNamedValue(nv *driver.NamedValue) error {
	if ck, ok := s.Stmt.(driver.NamedValueChecker); ok {
		return ck.CheckNamedValue(nv)
	}
	return s.c.CheckNamedValue(nv)
}

func (s *tstmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	res, err := s.exec.ExecContext(ctx, args)
	s.c.observe(s.sql, start, err)
	return res, err
}

func (s *tstmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	start := time.Now()
	rows, err := s.query.QueryContext(ctx, args)
	s.c.observe(s.sql, start, err)
	return rows, err
}
