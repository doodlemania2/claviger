package libsqlhttp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer is a minimal Hrana /v2/pipeline endpoint.
type fakeServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recorded
	nextBat  int
	// keepBaton false makes the server close every stream after a statement
	// (what sqld does outside a transaction)
	keepBaton bool
	expired   map[string]bool
	baseURL   string
	handler   func(st *stmt) (*stmtResult, *Error)
}

type recorded struct {
	Host  string
	Auth  string
	Baton string
	Types []string
	Stmts []stmt
	Batch *batch
}

func newFake(t *testing.T) *fakeServer {
	t.Helper()

	f := &fakeServer{keepBaton: true, expired: map[string]bool{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)

	return f
}

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var in pipelineRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	rec := recorded{Host: r.Host, Auth: r.Header.Get("Authorization"), Baton: in.Baton}
	for _, q := range in.Requests {
		rec.Types = append(rec.Types, q.Type)
		if q.Stmt != nil {
			rec.Stmts = append(rec.Stmts, *q.Stmt)
		}
		if q.Batch != nil {
			rec.Batch = q.Batch
		}
	}
	f.requests = append(f.requests, rec)

	w.Header().Set("Content-Type", "application/json")

	if in.Baton != "" && f.expired[in.Baton] {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(Error{Message: "The stream has expired due to inactivity", Code: "STREAM_EXPIRED"})
		return
	}
	if r.URL.Path != "/v2/pipeline" {
		http.NotFound(w, r)
		return
	}

	out := pipelineResponse{BaseURL: f.baseURL}
	closed := false
	for _, q := range in.Requests {
		switch q.Type {
		case "close":
			closed = true
			out.Results = append(out.Results, streamResult{Type: "ok", Response: &streamResponse{Type: "close"}})
		case "batch":
			raw, _ := json.Marshal(f.runBatch(q.Batch))
			out.Results = append(out.Results, streamResult{Type: "ok", Response: &streamResponse{Type: "batch", Result: raw}})
		case "execute":
			var res *stmtResult
			var serr *Error
			if f.handler != nil {
				res, serr = f.handler(q.Stmt)
			} else {
				res = &stmtResult{}
			}
			if serr != nil {
				out.Results = append(out.Results, streamResult{Type: "error", Error: serr})
				continue
			}
			raw, _ := json.Marshal(res)
			out.Results = append(out.Results, streamResult{Type: "ok", Response: &streamResponse{Type: "execute", Result: raw}})
		}
	}

	if !closed && f.keepBaton {
		f.nextBat++
		out.Baton = fmt.Sprintf("baton-%d", f.nextBat)
	}

	_ = json.NewEncoder(w).Encode(out)
}

// runBatch runs the steps with the handler, honoring their conditions.
func (f *fakeServer) runBatch(b *batch) batchResult {
	r := batchResult{StepResults: make([]*stmtResult, len(b.Steps)), StepErrors: make([]*Error, len(b.Steps))}
	for i, step := range b.Steps {
		if step.Condition != nil && r.StepResults[step.Condition.Step] == nil {
			continue
		}
		if f.handler != nil {
			r.StepResults[i], r.StepErrors[i] = f.handler(step.Stmt)
		} else {
			r.StepResults[i] = &stmtResult{}
		}
	}
	return r
}

func (f *fakeServer) reqs() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.requests...)
}

func openDB(t *testing.T, url string, opts ...Option) *sql.DB {
	t.Helper()

	c, err := NewConnector(url, opts...)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1) // one stream, so the baton chain is deterministic
	t.Cleanup(func() { _ = db.Close() })

	return db
}

func str(s string) *string { return &s }

func TestValueRoundTrip(t *testing.T) {
	f := newFake(t)
	// echo: every argument comes back as a column
	f.handler = func(st *stmt) (*stmtResult, *Error) {
		res := &stmtResult{}
		row := []value{}
		for i, a := range st.Args {
			res.Cols = append(res.Cols, column{Name: str(fmt.Sprintf("c%d", i))})
			row = append(row, a)
		}
		res.Rows = [][]value{row}
		return res, nil
	}

	db := openDB(t, f.URL)

	ts := time.Date(2026, 11, 29, 10, 11, 12, 500, time.FixedZone("x", 3600))
	blob := []byte{0, 1, 2, 255, 254}

	vals := make([]any, 7)
	ptrs := make([]any, 7)
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	err := db.QueryRow("echo", int64(-9007199254740993), 1.5, "héllo", blob, nil, true, ts).Scan(ptrs...)
	if err != nil {
		t.Fatal(err)
	}

	if vals[0] != int64(-9007199254740993) {
		t.Fatalf("int64: %#v", vals[0])
	}
	if vals[1] != 1.5 {
		t.Fatalf("float64: %#v", vals[1])
	}
	if vals[2] != "héllo" {
		t.Fatalf("string: %#v", vals[2])
	}
	if string(vals[3].([]byte)) != string(blob) {
		t.Fatalf("blob: %#v", vals[3])
	}
	if vals[4] != nil {
		t.Fatalf("nil: %#v", vals[4])
	}
	if vals[5] != int64(1) {
		t.Fatalf("bool: %#v", vals[5])
	}
	if vals[6] != ts.Format(textTimeFormat) {
		t.Fatalf("time: %#v", vals[6])
	}

	// the wire form: integers as strings, blobs as unpadded base64
	st := f.reqs()[0].Stmts[0]
	if st.Args[0].Type != "integer" || st.Args[0].Value != "-9007199254740993" {
		t.Fatalf("wire integer: %#v", st.Args[0])
	}
	if st.Args[3].Type != "blob" || *st.Args[3].Base64 != "AAEC//4" {
		t.Fatalf("wire blob: %#v", st.Args[3])
	}
}

func TestDecodeValue(t *testing.T) {
	if v := decodeValue(value{Type: "float", Value: float64(2)}, nil); v != 2.0 {
		t.Fatal(v)
	}
	if v := decodeValue(value{Type: "text", Value: "2026-01-02 03:04:05"}, nil); v != "2026-01-02 03:04:05" {
		t.Fatal("text without decltype must stay text", v)
	}
	dt := "DATETIME"
	got := decodeValue(value{Type: "text", Value: "2026-01-02 03:04:05.123Z"}, &dt)
	if _, ok := got.(string); !ok {
		// "Z" suffix is not one of the layouts: stays text
		t.Fatal(got)
	}
	got = decodeValue(value{Type: "text", Value: "2026-01-02 03:04:05"}, &dt)
	if tm, ok := got.(time.Time); !ok || tm.Year() != 2026 {
		t.Fatal(got)
	}
	b64 := "AAEC//4="
	if v := decodeValue(value{Type: "blob", Base64: &b64}, nil).([]byte); len(v) != 5 {
		t.Fatal("padded base64 must decode", v)
	}
}

func TestBatonPassingAndTransaction(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	rs := f.reqs()
	if len(rs) != 3 {
		t.Fatalf("want 3 requests, got %d", len(rs))
	}
	if rs[0].Baton != "" || rs[1].Baton != "baton-1" || rs[2].Baton != "baton-2" {
		t.Fatalf("baton chain: %q %q %q", rs[0].Baton, rs[1].Baton, rs[2].Baton)
	}
	for i, want := range []string{"BEGIN", "INSERT INTO t VALUES (1)", "COMMIT"} {
		if rs[i].Stmts[0].SQL != want {
			t.Fatalf("request %d: %q", i, rs[i].Stmts[0].SQL)
		}
	}
}

func TestCloseSendsCloseRequest(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	if _, err := db.Exec("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	rs := f.reqs()
	last := rs[len(rs)-1]
	if len(last.Types) != 1 || last.Types[0] != "close" || last.Baton != "baton-1" {
		t.Fatalf("last request: %#v", last)
	}
}

func TestNoBatonOutsideTransactionKeepsConnection(t *testing.T) {
	f := newFake(t)
	f.keepBaton = false
	db := openDB(t, f.URL)

	for i := 0; i < 3; i++ {
		if _, err := db.Exec("SELECT 1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range f.reqs() {
		if r.Baton != "" {
			t.Fatalf("unexpected baton %q", r.Baton)
		}
	}
}

func TestStreamLostInsideTransaction(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.keepBaton = false // the server drops the stream mid transaction
	f.mu.Unlock()

	_, err = tx.Exec("INSERT INTO t VALUES (1)")
	if !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("want ErrBadConn, got %v", err)
	}
	_ = tx.Rollback()
}

func TestBaseURL(t *testing.T) {
	second := newFake(t)
	first := newFake(t)
	first.baseURL = second.URL

	db := openDB(t, first.URL)
	for i := 0; i < 2; i++ {
		if _, err := db.Exec("SELECT 1"); err != nil {
			t.Fatal(err)
		}
	}

	if len(first.reqs()) != 1 || len(second.reqs()) != 1 {
		t.Fatalf("first=%d second=%d", len(first.reqs()), len(second.reqs()))
	}
	if second.reqs()[0].Baton != "baton-1" {
		t.Fatalf("the baton must follow the stream: %q", second.reqs()[0].Baton)
	}
}

func TestMultiStatementIsABatch(t *testing.T) {
	f := newFake(t)
	f.handler = func(st *stmt) (*stmtResult, *Error) {
		switch {
		case strings.HasPrefix(st.SQL, "BAD"):
			return nil, &Error{Message: "SQLite error: bad", Code: "SQLITE_ERROR"}
		case strings.HasPrefix(st.SQL, "SELECT 2"):
			return &stmtResult{Cols: []column{{Name: str("2")}}, Rows: [][]value{{{Type: "integer", Value: "2"}}}}, nil
		}
		return &stmtResult{AffectedRowCount: int64(len(st.SQL))}, nil
	}
	db := openDB(t, f.URL)

	res, err := db.Exec("CREATE TABLE a (x); INSERT INTO a VALUES ('1;2');\n-- c\nINSERT INTO a VALUES (3);")
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != int64(len("INSERT INTO a VALUES (3)")) {
		t.Fatalf("the result must be the one of the last statement, got %d", n)
	}

	rs := f.reqs()
	if len(rs) != 1 || rs[0].Batch == nil || len(rs[0].Batch.Steps) != 3 {
		t.Fatalf("%#v", rs)
	}
	for i, step := range rs[0].Batch.Steps {
		if (i == 0) != (step.Condition == nil) || (i > 0 && *step.Condition != batchCond{Type: "ok", Step: i - 1}) {
			t.Fatalf("step %d must depend on the one before it: %#v", i, step.Condition)
		}
	}

	// a failure in the middle is reported and the rest does not run
	if _, err := db.Exec("INSERT INTO a VALUES (1); BAD; INSERT INTO a VALUES (2)"); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("the error of a later statement was lost: %v", err)
	}

	// a query returns the rows of the last statement
	var two int
	if err := db.QueryRow("SELECT 1; SELECT 2;").Scan(&two); err != nil || two != 2 {
		t.Fatalf("%d, %v", two, err)
	}

	// one statement (semicolon in a literal, trailing semicolon) stays an execute
	for _, q := range []string{"INSERT INTO a VALUES ('x;y')", "SELECT 1;", "SELECT 1; -- done", "SELECT \"a;b\" /* ; */"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
		last := f.reqs()[len(f.reqs())-1]
		if last.Types[0] != "execute" {
			t.Fatalf("%q was sent as %s", q, last.Types[0])
		}
	}

	// several statements with arguments are refused, before any request
	n := len(f.reqs())
	if _, err := db.Exec("INSERT INTO a VALUES (?); INSERT INTO a VALUES (?)", 1, 2); err == nil ||
		!strings.Contains(err.Error(), "several statements with arguments") {
		t.Fatalf("got %v", err)
	}
	if len(f.reqs()) != n {
		t.Fatal("a refused statement must not reach the server")
	}
}

func TestSplitStatements(t *testing.T) {
	const trigger = "CREATE TEMP TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; SELECT CASE WHEN 1 THEN 2 END; END"

	for q, want := range map[string][]string{
		"":                             nil,
		" ; -- x":                      nil,
		"SELECT 1":                     {"SELECT 1"},
		"SELECT 1;;  ":                 {"SELECT 1"},
		"SELECT 1; SELECT 2":           {"SELECT 1", "SELECT 2"},
		"SELECT ';'; SELECT 2":         {"SELECT ';'", "SELECT 2"},
		"SELECT 'it''s; here'":         {"SELECT 'it''s; here'"},
		"SELECT `a;b`, [c;d], \"e;f\"": {"SELECT `a;b`, [c;d], \"e;f\""},
		"SELECT 1; -- SELECT 2":        {"SELECT 1"},
		"SELECT 1; /* unterminated":    {"SELECT 1"},
		"SELECT 'unterminated; x":      {"SELECT 'unterminated; x"},
		"SELECT 1 -- ; SELECT 2\n;x":   {"SELECT 1", "x"},
		"SELECT 1 /* ; */ + 1; y":      {"SELECT 1 /* ; */ + 1", "y"},
		"/* c */ BEGIN; a; COMMIT":     {"BEGIN", "a", "COMMIT"},
		trigger:                        {trigger},
		trigger + "; SELECT 3;":        {trigger, "SELECT 3"},
		"create table trigger_x(a);b":  {"create table trigger_x(a)", "b"},
		"SELECT 1-1/1; é":              {"SELECT 1-1/1", "é"},
	} {
		if got := splitStatements(q); !slices.Equal(got, want) {
			t.Errorf("%q: got %q want %q", q, got, want)
		}
	}
}

func TestExpiredStreamRetry(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	if _, err := db.Exec("SELECT 1"); err != nil { // leaves the stream baton-1 open
		t.Fatal(err)
	}
	f.mu.Lock()
	f.expired["baton-1"] = true
	f.mu.Unlock()

	if _, err := db.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatalf("an idle expired stream must be reopened: %v", err)
	}

	rs := f.reqs()
	if len(rs) != 3 || rs[1].Baton != "baton-1" || rs[2].Baton != "" || rs[2].Stmts[0].SQL != "INSERT INTO t VALUES (1)" {
		t.Fatalf("%#v", rs)
	}
}

func TestExpiredStreamInsideTransactionIsNotRetried(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.expired["baton-1"] = true
	f.mu.Unlock()

	_, err = tx.Exec("INSERT INTO t VALUES (1)")
	if !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("want ErrBadConn, got %v", err)
	}
	if n := len(f.reqs()); n != 2 {
		t.Fatalf("the statement must not be re-sent on a new stream: %d requests", n)
	}
	_ = tx.Rollback()

	// the pool drops the broken connection and the next call works
	if _, err := db.Exec("SELECT 1"); err != nil {
		t.Fatal(err)
	}
}

func TestStatementErrorKeepsConnection(t *testing.T) {
	f := newFake(t)
	f.handler = func(st *stmt) (*stmtResult, *Error) {
		if strings.HasPrefix(st.SQL, "BAD") {
			return nil, &Error{Message: "SQLite input error: UNIQUE constraint failed: t.x", Code: "SQLITE_CONSTRAINT"}
		}
		return &stmtResult{AffectedRowCount: 3, LastInsertRowID: str("42")}, nil
	}
	db := openDB(t, f.URL)

	_, err := db.Exec("BAD")
	var se *Error
	if !errors.As(err, &se) || se.Code != "SQLITE_CONSTRAINT" || !strings.Contains(err.Error(), "UNIQUE constraint failed") {
		t.Fatalf("got %v", err)
	}

	res, err := db.Exec("INSERT")
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := res.LastInsertId(); id != 42 {
		t.Fatal(id)
	}
	if n, _ := res.RowsAffected(); n != 3 {
		t.Fatal(n)
	}

	// the same stream carried on after the error
	rs := f.reqs()
	if rs[1].Baton != "baton-1" {
		t.Fatalf("baton after a statement error: %q", rs[1].Baton)
	}
}

func TestNamedArgs(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	if _, err := db.Exec("SELECT :a, @b", sql.Named("a", 1), sql.Named("b", "x")); err != nil {
		t.Fatal(err)
	}
	st := f.reqs()[0].Stmts[0]
	if len(st.NamedArgs) != 2 || st.NamedArgs[0].Name != "a" || st.NamedArgs[1].Value.Value != "x" || len(st.Args) != 0 {
		t.Fatalf("%#v", st)
	}

	if _, err := db.Exec("SELECT ?, :b", 1, sql.Named("b", 2)); err == nil {
		t.Fatal("mixing positional and named arguments must fail")
	}
}

func TestAuthHeaderAndTokenNeverInErrors(t *testing.T) {
	const token = "s3cr3t-token-value"

	f := newFake(t)
	f.handler = func(st *stmt) (*stmtResult, *Error) {
		return nil, &Error{Message: "bad auth " + token}
	}
	db := openDB(t, f.URL, WithAuthToken(token))

	_, err := db.Exec("SELECT 1")
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked or no error: %v", err)
	}
	if got := f.reqs()[0].Auth; got != "Bearer "+token {
		t.Fatalf("auth header %q", got)
	}

	// a server that echoes the token in an HTTP level error
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized: "+r.Header.Get("Authorization"), http.StatusUnauthorized)
	}))
	defer bad.Close()

	db2 := openDB(t, bad.URL, WithAuthToken(token))
	err = db2.Ping()
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "401") {
		t.Fatalf("got %v", err)
	}

	// a transport error that mentions the token (custom client)
	c := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed for " + token)
	})}
	db3 := openDB(t, "http://example.invalid", WithAuthToken(token), WithHTTPClient(c))
	err = db3.Ping()
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProxyKeepsHostHeader(t *testing.T) {
	f := newFake(t)
	db := openDB(t, "http://tenant.libsql.test:8080", WithProxy(f.URL))

	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	if got := f.reqs()[0].Host; got != "tenant.libsql.test:8080" {
		t.Fatalf("Host header %q", got)
	}
}

func TestNewConnectorURLRules(t *testing.T) {
	for _, tc := range []struct {
		url  string
		opts []Option
		ok   bool
	}{
		{"libsql://db.turso.io", nil, true},
		{"libsql://host:8080", []Option{WithTLS(false)}, true},
		{"libsql://host", []Option{WithTLS(false)}, false}, // needs a port
		{"http://host:8080", nil, true},
		{"https://host", nil, true},
		{"https://host", []Option{WithTLS(false)}, false},
		{"http://host", []Option{WithTLS(true)}, false},
		{"ws://host", nil, false},
		{"wss://host", nil, false},
		{"libsql://", nil, false},
		{"http://host", []Option{WithProxy("")}, false},
		{"http://host", []Option{WithProxy("ftp://x")}, false},
	} {
		_, err := NewConnector(tc.url, tc.opts...)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v want ok=%v", tc.url, err, tc.ok)
		}
	}

	c, _ := NewConnector("libsql://db.turso.io?x=1")
	if got := c.(*connector).baseURL; got != "https://db.turso.io" {
		t.Fatal(got)
	}
}

func TestQueryColumnsAndDecltype(t *testing.T) {
	f := newFake(t)
	f.handler = func(*stmt) (*stmtResult, *Error) {
		return &stmtResult{
			Cols: []column{{Name: str("id"), Type: str("INTEGER")}, {Name: str("at"), Type: str("datetime")}},
			Rows: [][]value{
				{{Type: "integer", Value: "7"}, {Type: "text", Value: "2026-01-02 03:04:05"}},
				{{Type: "null"}, {Type: "null"}},
			},
		}, nil
	}
	db := openDB(t, f.URL)

	rows, err := db.Query("SELECT id, at FROM t")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	cols, _ := rows.Columns()
	if strings.Join(cols, ",") != "id,at" {
		t.Fatal(cols)
	}
	types, _ := rows.ColumnTypes()
	if types[0].DatabaseTypeName() != "INTEGER" {
		t.Fatal(types[0].DatabaseTypeName())
	}

	n := 0
	for rows.Next() {
		var id sql.NullInt64
		var at sql.NullTime
		if err := rows.Scan(&id, &at); err != nil {
			t.Fatal(err)
		}
		if n == 0 && (id.Int64 != 7 || at.Time.Year() != 2026) {
			t.Fatal(id, at)
		}
		n++
	}
	if n != 2 {
		t.Fatal(n)
	}
}

func TestPrepared(t *testing.T) {
	f := newFake(t)
	db := openDB(t, f.URL)

	stmt, err := db.PrepareContext(context.Background(), "INSERT INTO t VALUES (?)")
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()

	for i := 0; i < 2; i++ {
		if _, err := stmt.Exec(i); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(f.reqs()); n != 2 {
		t.Fatal(n)
	}
}

// Closing the database ends its TCP connections (a sqld has a limited number of them).
func TestCloseEndsTheConnections(t *testing.T) {
	var open atomic.Int32

	srv := httptest.NewUnstartedServer(http.HandlerFunc((&fakeServer{keepBaton: true}).serve))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	srv.Start()
	defer srv.Close()

	c, err := NewConnector(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	if _, err := db.Exec("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if open.Load() != 1 {
		t.Fatalf("%d connections", open.Load())
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && open.Load() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
}
