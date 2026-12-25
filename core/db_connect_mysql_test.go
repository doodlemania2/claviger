package core

// Fork-local addition — not upstream PocketBase (issue #106).

import (
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestMySQLDSNOwnedOptions: the session options that the dialect relies on are
// set, and the URL cannot turn them off.
func TestMySQLDSNOwnedOptions(t *testing.T) {
	for _, rawURL := range []string{
		"mysql://u:p@db.example.com/app",
		"mysql://u:p@db.example.com/app?clientFoundRows=false&multiStatements=false&parseTime=true&sql_mode=''",
	} {
		dsn, err := mysqlDSN(rawURL)
		if err != nil {
			t.Fatal(err)
		}

		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}

		if cfg.Addr != "db.example.com:3306" || cfg.DBName != "app" {
			t.Errorf("%s: addr=%q db=%q", rawURL, cfg.Addr, cfg.DBName)
		}
		if !cfg.ClientFoundRows {
			t.Errorf("%s: RowsAffected must count the matched rows, not the changed ones", rawURL)
		}
		if !cfg.MultiStatements || cfg.ParseTime {
			t.Errorf("%s: multiStatements=%v parseTime=%v", rawURL, cfg.MultiStatements, cfg.ParseTime)
		}
		if got := cfg.Params["sql_mode"]; got != "'"+mysqlSQLMode+"'" {
			t.Errorf("%s: sql_mode=%s", rawURL, got)
		}
	}
}
