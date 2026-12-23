package cmd

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// Fork-local (Claviger #75, #106): how `keys check` opens the data database of
// each engine. The app may be running on it, so nothing here writes.

// fieldKeysDB is an open data database with what `keys check` asks it.
type fieldKeysDB struct {
	db        *sql.DB
	hasTable  bool
	keysQuery string
}

const fieldKeysQuery = "SELECT collectionRef, fieldRef, keyId, kekId, wrapped FROM " + core.CollectionNameFieldKeys

// openFieldKeysDB opens the database that rawURL (CLAVIGER_DB_URL) selects, or
// the SQLite file when it is empty. A non-empty skip says why it could not be
// inspected; the db is nil then.
func openFieldKeysDB(ctx context.Context, dbPath, rawURL string) (src *fieldKeysDB, skip string) {
	scheme, _, _ := strings.Cut(strings.ToLower(rawURL), "://")

	switch scheme {
	case "":
		return openFieldKeysSQLite(ctx, dbPath)
	case "libsql", "http", "https":
		return openFieldKeysEngine(core.LibSQLDBConnect(rawURL), rawURL)
	case "mysql", "mariadb":
		return openFieldKeysEngine(core.MySQLDBConnect(rawURL), rawURL)
	case "sqlserver", "mssql":
		return openFieldKeysEngine(core.MSSQLDBConnect(rawURL), rawURL)
	}

	return openFieldKeysPostgres(ctx, rawURL)
}

// openFieldKeysEngine opens an engine that has no read-only session: the check
// only sends SELECT statements.
func openFieldKeysEngine(connect core.DBConnectFunc, rawURL string) (*fieldKeysDB, string) {
	db, err := connect("")
	if err != nil {
		return nil, "cannot open the database: " + redactURL(err, rawURL)
	}
	db.DB().SetMaxOpenConns(1)

	// an unreadable catalog looks like a missing table: tell them apart
	var one int
	if err := db.NewQuery("SELECT 1").Row(&one); err != nil {
		_ = db.Close()
		return nil, "cannot read the database: " + redactURL(err, rawURL)
	}

	return &fieldKeysDB{
		db:        db.DB(),
		hasTable:  dialect.Of(db).HasTable(db, core.CollectionNameFieldKeys),
		keysQuery: fieldKeysQuery,
	}, ""
}

// openFieldKeysPostgres opens the connection read-only, and the pre-feature
// table check uses the catalog.
func openFieldKeysPostgres(ctx context.Context, rawURL string) (*fieldKeysDB, string) {
	db, err := sql.Open("pgx", rawURL)
	if err != nil {
		return nil, "cannot open the database: " + redactURL(err, rawURL)
	}
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, "SET default_transaction_read_only = on"); err != nil {
		_ = db.Close()
		return nil, "cannot read the database: " + redactURL(err, rawURL)
	}

	return probeFieldKeysTable(ctx, db, rawURL,
		"SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1",
		`SELECT "collectionRef", "fieldRef", "keyId", "kekId", "wrapped" FROM "`+core.CollectionNameFieldKeys+`"`)
}

// openFieldKeysSQLite opens the file immutable: the outgoing replica still owns it.
func openFieldKeysSQLite(ctx context.Context, dbPath string) (*fieldKeysDB, string) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, "cannot resolve the database path"
	}

	if _, err := os.Stat(abs); err != nil {
		return nil, "no database at " + abs + " yet"
	}

	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1"}

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, "cannot open the database: " + err.Error()
	}
	db.SetMaxOpenConns(1)

	return probeFieldKeysTable(ctx, db, "", "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", fieldKeysQuery)
}

func probeFieldKeysTable(ctx context.Context, db *sql.DB, rawURL, hasTableQuery, keysQuery string) (*fieldKeysDB, string) {
	var n int
	if err := db.QueryRowContext(ctx, hasTableQuery, core.CollectionNameFieldKeys).Scan(&n); err != nil {
		_ = db.Close()
		return nil, "cannot read the database: " + redactURL(err, rawURL)
	}

	return &fieldKeysDB{db: db, hasTable: n > 0, keysQuery: keysQuery}, ""
}

// redactURL keeps a connection URL (it carries the password) out of an error message.
func redactURL(err error, url string) string {
	if url == "" {
		return err.Error()
	}

	return strings.ReplaceAll(err.Error(), url, "<redacted>")
}
