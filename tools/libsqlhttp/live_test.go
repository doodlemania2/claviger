//go:build libsql

package libsqlhttp

// Live tests against a sqld (docs/datastores.md "libSQL"), only with -tags libsql:
//
//	CLAVIGER_TEST_LIBSQL_URL=http://127.0.0.1:18080 go test -tags libsql ./tools/libsqlhttp

import (
	"bytes"
	"database/sql"
	"os"
	"testing"
	"time"
)

func liveDB(t *testing.T) *sql.DB {
	t.Helper()

	raw := os.Getenv("CLAVIGER_TEST_LIBSQL_URL")
	if raw == "" {
		t.Fatal("the libsql build tag needs CLAVIGER_TEST_LIBSQL_URL")
	}

	db := openDB(t, raw)
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}

	return db
}

func TestLiveRoundTrip(t *testing.T) {
	db := liveDB(t)

	if _, err := db.Exec(`DROP TABLE IF EXISTS drv_live; CREATE TABLE drv_live (id INTEGER PRIMARY KEY, n INTEGER, f REAL, s TEXT, b BLOB, at DATETIME);`); err != nil {
		t.Fatal(err)
	}
	defer db.Exec("DROP TABLE IF EXISTS drv_live") //nolint:errcheck

	blob := []byte{0, 1, 2, 255}
	at := time.Date(2026, 11, 29, 1, 2, 3, 0, time.UTC)

	res, err := db.Exec("INSERT INTO drv_live (n, f, s, b, at) VALUES (?, ?, ?, ?, ?)", int64(1)<<60, 2.5, "a;b", blob, at)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("rows affected %d", n)
	}
	if id, _ := res.LastInsertId(); id != 1 {
		t.Fatalf("last insert id %d", id)
	}

	var (
		n  int64
		f  float64
		s  string
		b  []byte
		tm time.Time
	)
	if err := db.QueryRow("SELECT n, f, s, b, at FROM drv_live WHERE id = :id", sql.Named("id", 1)).Scan(&n, &f, &s, &b, &tm); err != nil {
		t.Fatal(err)
	}
	if n != 1<<60 || f != 2.5 || s != "a;b" || !bytes.Equal(b, blob) || !tm.Equal(at) {
		t.Fatalf("got %v %v %q %v %v", n, f, s, b, tm)
	}

	// several statements with a trailing semicolon, as a batch
	if _, err := db.Exec("INSERT INTO drv_live (s) VALUES ('x'); INSERT INTO drv_live (s) VALUES ('y');"); err != nil {
		t.Fatal(err)
	}
	var c int
	if err := db.QueryRow("SELECT count(*) FROM drv_live").Scan(&c); err != nil || c != 3 {
		t.Fatalf("count %d, %v", c, err)
	}

	// a statement that the server cannot parse fails the script, and nothing of it runs
	if _, err := db.Exec("INSERT INTO drv_live (s) VALUES ('z'); invalid"); err == nil {
		t.Fatal("the syntax error of the second statement was lost")
	}
	if err := db.QueryRow("SELECT count(*) FROM drv_live").Scan(&c); err != nil || c != 3 {
		t.Fatalf("count %d, %v", c, err)
	}

	// the semicolons in a trigger body do not split it
	if _, err := db.Exec("CREATE TRIGGER drv_live_tr AFTER INSERT ON drv_live BEGIN UPDATE drv_live SET n = 7; UPDATE drv_live SET f = 8; END; INSERT INTO drv_live (s) VALUES ('t');"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT count(*) FROM drv_live WHERE n = 7 AND f = 8").Scan(&c); err != nil || c != 4 {
		t.Fatalf("trigger: %d rows, %v", c, err)
	}
}

// the server drops an idle stream after about 10 seconds: a pooled connection
// must carry on, and a transaction must roll back cleanly.
func TestLiveIdleStreamExpiry(t *testing.T) {
	if testing.Short() {
		t.Skip("sleeps 12 seconds")
	}

	db := liveDB(t)

	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS drv_idle (x)"); err != nil {
		t.Fatal(err)
	}
	defer db.Exec("DROP TABLE IF EXISTS drv_idle") //nolint:errcheck

	// leave a stream open (inside a transaction the baton stays alive)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO drv_idle VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(12 * time.Second)
	if _, err := tx.Exec("INSERT INTO drv_idle VALUES (2)"); err == nil {
		t.Fatal("a transaction idle for 12 seconds must fail, not silently restart")
	}
	_ = tx.Rollback()

	// the pool recovers and nothing of the lost transaction is visible
	var n int
	if err := db.QueryRow("SELECT count(*) FROM drv_idle").Scan(&n); err != nil || n != 0 {
		t.Fatalf("count %d, %v", n, err)
	}

	// an idle autocommit connection
	time.Sleep(12 * time.Second)
	if err := db.QueryRow("SELECT count(*) FROM drv_idle").Scan(&n); err != nil {
		t.Fatal(err)
	}
}
