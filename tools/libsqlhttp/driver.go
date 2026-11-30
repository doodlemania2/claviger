// Package libsqlhttp is a small pure Go (no CGO) database/sql driver for a
// libSQL server (sqld, Turso) that speaks Hrana over HTTP (POST /v2/pipeline).
//
// Fork-local addition — not upstream PocketBase (issue #106). It replaces the
// deprecated github.com/tursodatabase/libsql-client-go (see the NOTICE in
// hrana.go).
//
// One driver.Conn is one Hrana stream: the server hands out a baton with every
// response and the next request must present it, which is what makes
// BEGIN ... COMMIT work across requests. Statements without a transaction on a
// stream that the server has already closed (idle for about 10 seconds) are
// re-run once on a fresh stream; a transaction is never retried.
//
// Not supported: websockets, embedded replicas, read only transactions and
// isolation levels other than the default.
package libsqlhttp

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"
	"time"
)

// Option configures [NewConnector].
type Option func(*config) error

type config struct {
	token  string
	tls    *bool
	proxy  string
	client *http.Client
}

// WithAuthToken sends "Authorization: Bearer <token>" with every request.
func WithAuthToken(token string) Option {
	return func(c *config) error {
		c.token = token
		return nil
	}
}

// WithTLS forces TLS on (https) or off (http) for a libsql:// URL.
// Turning TLS off needs an explicit port in the URL.
func WithTLS(on bool) Option {
	return func(c *config) error {
		c.tls = &on
		return nil
	}
}

// WithProxy connects to the http:// or https:// address of proxy while the
// host of the URL is sent as the HTTP Host header (a sqld behind an ingress,
// or one namespace of a multi tenant sqld, which picks it from the host name).
func WithProxy(proxy string) Option {
	return func(c *config) error {
		if proxy == "" {
			return errors.New("libsqlhttp: proxy must not be empty")
		}
		c.proxy = proxy
		return nil
	}
}

// WithHTTPClient replaces the default HTTP client (for tests and custom transports).
func WithHTTPClient(client *http.Client) Option {
	return func(c *config) error {
		c.client = client
		return nil
	}
}

type connector struct {
	baseURL string // where requests go (the proxy address when set)
	host    string // Host header, "" to use the one of baseURL
	token   string
	client  *http.Client
}

// NewConnector validates the URL (libsql://, http:// or https://) and returns
// a [driver.Connector] for [sql.OpenDB]. It does not connect.
func NewConnector(rawURL string, opts ...Option) (driver.Connector, error) {
	cfg := &config{}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}

	u, err := neturl.Parse(rawURL)
	if err != nil {
		return nil, errors.New("libsqlhttp: invalid URL")
	}
	if u.Host == "" {
		return nil, errors.New("libsqlhttp: the URL has no host")
	}

	switch strings.ToLower(u.Scheme) {
	case "libsql":
		if cfg.tls == nil || *cfg.tls {
			u.Scheme = "https"
		} else {
			if u.Port() == "" {
				return nil, errors.New("libsqlhttp: a libsql:// URL without TLS must specify an explicit port")
			}
			u.Scheme = "http"
		}
	case "https":
		if cfg.tls != nil && !*cfg.tls {
			return nil, errors.New("libsqlhttp: an https:// URL cannot opt out of TLS")
		}
	case "http":
		if cfg.tls != nil && *cfg.tls {
			return nil, errors.New("libsqlhttp: an http:// URL cannot opt in to TLS")
		}
	default:
		return nil, errors.New("libsqlhttp: the scheme must be libsql://, http:// or https:// (websockets are not supported)")
	}

	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil

	c := &connector{token: cfg.token, client: cfg.client}

	if cfg.proxy != "" {
		pu, err := neturl.Parse(cfg.proxy)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			return nil, errors.New("libsqlhttp: proxy must be an http:// or https:// address")
		}
		c.host = u.Host
		u.Host = pu.Host
		u.Scheme = pu.Scheme
	}
	c.baseURL = strings.TrimRight(u.String(), "/")

	if c.client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConnsPerHost = 32
		c.client = &http.Client{Transport: tr}
	}

	return c, nil
}

// Connect implements [driver.Connector]. The stream is opened lazily, by the
// first statement.
func (c *connector) Connect(context.Context) (driver.Conn, error) {
	return &conn{c: c, baseURL: c.baseURL}, nil
}

// Driver implements [driver.Connector].
func (c *connector) Driver() driver.Driver { return drv{} }

type drv struct{}

func (drv) Open(string) (driver.Conn, error) {
	return nil, errors.New("libsqlhttp: use NewConnector with sql.OpenDB")
}

// conn is one Hrana stream.
type conn struct {
	c       *connector
	baseURL string // the server may move the stream (base_url)
	baton   string
	inTx    bool
	bad     bool
}

var (
	_ driver.Conn               = (*conn)(nil)
	_ driver.ConnBeginTx        = (*conn)(nil)
	_ driver.ConnPrepareContext = (*conn)(nil)
	_ driver.ExecerContext      = (*conn)(nil)
	_ driver.QueryerContext     = (*conn)(nil)
	_ driver.Pinger             = (*conn)(nil)
	_ driver.SessionResetter    = (*conn)(nil)
	_ driver.Validator          = (*conn)(nil)
)

// redact keeps the auth token out of an error message.
func (c *connector) redact(err error) error {
	if err == nil || c.token == "" || !strings.Contains(err.Error(), c.token) {
		return err
	}
	return redacted{msg: strings.ReplaceAll(err.Error(), c.token, "<redacted>"), err: err}
}

type redacted struct {
	msg string
	err error
}

func (r redacted) Error() string { return r.msg }

// Is and As expose the cause (ErrBadConn, context errors) without its text.
func (r redacted) Is(target error) bool { return errors.Is(r.err, target) }
func (r redacted) As(target any) bool   { return errors.As(r.err, target) }

// post sends one pipeline request on the stream with the given baton.
func (c *conn) post(ctx context.Context, baton string, reqs []streamRequest) (*pipelineResponse, error) {
	body, err := json.Marshal(pipelineRequest{Baton: baton, Requests: reqs})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v2/pipeline", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.c.token)
	}
	if c.c.host != "" {
		req.Host = c.c.host
	}

	res, err := c.c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	if res.StatusCode != http.StatusOK {
		var he struct {
			Error   string `json:"error"`
			Message string `json:"message"`
			Code    string `json:"code"`
		}
		if json.Unmarshal(data, &he) == nil && (he.Message != "" || he.Error != "") {
			msg := he.Message
			if msg == "" {
				msg = he.Error
			}
			return nil, &Error{Message: fmt.Sprintf("libsql server error %d: %s", res.StatusCode, msg), Code: he.Code}
		}
		return nil, &Error{Message: fmt.Sprintf("libsql server error %d: %s", res.StatusCode, strings.TrimSpace(string(data)))}
	}

	var out pipelineResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("libsqlhttp: invalid server response: %w", err)
	}

	return &out, nil
}

// pipeline runs the requests on this stream and returns their responses.
// A statement error is returned as *Error and leaves the connection usable.
func (c *conn) pipeline(ctx context.Context, reqs ...streamRequest) ([]*streamResponse, error) {
	if c.bad {
		return nil, driver.ErrBadConn
	}

	res, err := c.post(ctx, c.baton, reqs)

	var se *Error
	if errors.As(err, &se) && se.streamGone() {
		wasTx := c.inTx
		c.baton = ""
		c.inTx = false
		if wasTx {
			// the transaction is lost with the stream: never re-run inside one
			c.bad = true
			return nil, c.c.redact(fmt.Errorf("libsql stream expired inside a transaction: %w", driver.ErrBadConn))
		}
		// nothing was executed on a closed stream: open a fresh one, once
		res, err = c.post(ctx, "", reqs)
	}

	if err != nil {
		if c.baton != "" || c.inTx || !errors.As(err, &se) {
			// a transport failure or a server error on a live stream:
			// its state is unknown, so the connection is dropped
			c.bad = true
		}
		return nil, c.c.redact(err)
	}

	c.baton = res.Baton
	if res.BaseURL != "" {
		c.baseURL = strings.TrimRight(res.BaseURL, "/")
	}
	if c.baton == "" && c.inTx {
		c.inTx = false
		c.bad = true
		return nil, c.c.redact(fmt.Errorf("libsql stream closed inside a transaction: %w", driver.ErrBadConn))
	}

	out := make([]*streamResponse, 0, len(res.Results))
	for _, r := range res.Results {
		if r.Error != nil {
			return nil, c.c.redact(r.Error)
		}
		if r.Response == nil {
			return nil, errors.New("libsqlhttp: no response received")
		}
		out = append(out, r.Response)
	}
	if len(out) != len(reqs) {
		return nil, errors.New("libsqlhttp: unexpected number of responses")
	}

	return out, nil
}

func buildStmt(query string, args []driver.NamedValue, wantRows bool) (*stmt, error) {
	st := &stmt{SQL: query, WantRows: wantRows}
	if len(args) == 0 {
		return st, nil
	}

	sorted := make([]driver.NamedValue, len(args))
	copy(sorted, args)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Ordinal < sorted[j].Ordinal })

	named := sorted[0].Name != ""
	for _, a := range sorted {
		if (a.Name != "") != named {
			return nil, errors.New("libsqlhttp: positional and named arguments cannot be mixed")
		}
		v, err := encodeValue(a.Value)
		if err != nil {
			return nil, err
		}
		if named {
			st.NamedArgs = append(st.NamedArgs, namedArg{Name: a.Name, Value: v})
		} else {
			st.Args = append(st.Args, v)
		}
	}

	return st, nil
}

func (c *conn) execute(ctx context.Context, query string, args []driver.NamedValue, wantRows bool) (*stmtResult, error) {
	st, err := buildStmt(query, args, wantRows)
	if err != nil {
		return nil, err
	}

	resp, err := c.pipeline(ctx, streamRequest{Type: "execute", Stmt: st})
	if err != nil {
		return nil, err
	}
	if resp[0].Type != "execute" {
		return nil, fmt.Errorf("libsqlhttp: unexpected response type %q", resp[0].Type)
	}

	var r stmtResult
	if err := json.Unmarshal(resp[0].Result, &r); err != nil {
		return nil, fmt.Errorf("libsqlhttp: invalid statement result: %w", err)
	}

	return &r, nil
}

type result struct{ id, changes int64 }

func (r result) LastInsertId() (int64, error) { return r.id, nil }
func (r result) RowsAffected() (int64, error) { return r.changes, nil }

// ExecContext runs query. Several statements without arguments (what the
// system migrations send) go to the server as one Hrana "sequence", which
// splits them itself, so no SQL parser is needed here; that call reports 0
// affected rows and no insert id. Several statements WITH arguments are
// refused, see the package notes in docs/datastores.md.
func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if hasMultipleStatements(query) {
		if len(args) > 0 {
			return nil, errors.New("libsqlhttp: several statements with arguments are not supported, run them one by one")
		}
		if _, err := c.pipeline(ctx, streamRequest{Type: "sequence", SQL: query}); err != nil {
			return nil, err
		}
		return result{}, nil
	}

	r, err := c.execute(ctx, query, args, false)
	if err != nil {
		return nil, err
	}

	return result{id: r.lastInsertID(), changes: r.AffectedRowCount}, nil
}

// QueryContext runs one statement and buffers its rows.
func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	r, err := c.execute(ctx, query, args, true)
	if err != nil {
		return nil, err
	}

	return &rows{res: r}, nil
}

// PrepareContext only keeps the SQL: Hrana statements are sent whole.
func (c *conn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return &preparedStmt{c: c, query: query}, nil
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

// Ping sends SELECT 1, which also checks the token.
func (c *conn) Ping(ctx context.Context) error {
	_, err := c.execute(ctx, "SELECT 1", nil, false)
	return err
}

// ResetSession is called when a pooled connection is reused. An idle stream
// is kept: if the server dropped it meanwhile, the next statement opens a new one.
func (c *conn) ResetSession(context.Context) error {
	if c.bad {
		return driver.ErrBadConn
	}
	return nil
}

// IsValid tells the pool to discard a connection whose stream state is unknown.
func (c *conn) IsValid() bool { return !c.bad }

// Close closes the stream on the server (best effort).
func (c *conn) Close() error {
	if c.baton == "" || c.bad {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _ = c.post(ctx, c.baton, []streamRequest{{Type: "close"}})
	c.baton = ""
	c.inTx = false

	return nil
}

func (c *conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx runs BEGIN on the stream; the transaction lives on the server until
// COMMIT or ROLLBACK (or until the stream expires after about 10 idle seconds).
func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly {
		return nil, errors.New("libsqlhttp: read only transactions are not supported")
	}
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) {
		return nil, fmt.Errorf("libsqlhttp: isolation level %d is not supported", opts.Isolation)
	}

	if _, err := c.execute(ctx, "BEGIN", nil, false); err != nil {
		return nil, err
	}
	c.inTx = true

	return &tx{c: c}, nil
}

type tx struct{ c *conn }

func (t *tx) Commit() error   { return t.end("COMMIT") }
func (t *tx) Rollback() error { return t.end("ROLLBACK") }

func (t *tx) end(stmt string) error {
	c := t.c
	if c.bad {
		return driver.ErrBadConn
	}
	// inTx stays set while COMMIT/ROLLBACK is sent, so a stream that expired
	// meanwhile reports the lost transaction instead of being re-run (a COMMIT
	// on a fresh stream would fail with "no transaction is active")
	_, err := c.execute(context.Background(), stmt, nil, false)
	c.inTx = false
	if err != nil {
		// the state of the transaction on the server is unknown
		c.bad = true
	}

	return err
}

type preparedStmt struct {
	c     *conn
	query string
}

var (
	_ driver.StmtExecContext  = (*preparedStmt)(nil)
	_ driver.StmtQueryContext = (*preparedStmt)(nil)
)

func (s *preparedStmt) Close() error  { return nil }
func (s *preparedStmt) NumInput() int { return -1 }

func (s *preparedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.c.ExecContext(ctx, s.query, args)
}

func (s *preparedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.QueryContext(ctx, s.query, args)
}

func toNamed(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return out
}

func (s *preparedStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), toNamed(args))
}

func (s *preparedStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), toNamed(args))
}

// rows is a fully buffered result.
type rows struct {
	res *stmtResult
	idx int
}

var (
	_ driver.Rows                           = (*rows)(nil)
	_ driver.RowsColumnTypeDatabaseTypeName = (*rows)(nil)
)

func (r *rows) Columns() []string {
	out := make([]string, len(r.res.Cols))
	for i, c := range r.res.Cols {
		if c.Name != nil {
			out[i] = *c.Name
		}
	}
	return out
}

func (r *rows) ColumnTypeDatabaseTypeName(i int) string {
	if i < len(r.res.Cols) && r.res.Cols[i].Type != nil {
		return strings.ToUpper(*r.res.Cols[i].Type)
	}
	return ""
}

func (r *rows) Close() error { return nil }

func (r *rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.res.Rows) {
		return io.EOF
	}

	row := r.res.Rows[r.idx]
	r.idx++

	for i := range dest {
		if i >= len(row) {
			dest[i] = nil
			continue
		}
		dest[i] = decodeValue(row[i], r.res.Cols[i].Type)
	}

	return nil
}
