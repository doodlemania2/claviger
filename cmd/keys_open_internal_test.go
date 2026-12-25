package cmd

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// `keys check` runs while the server may own the database: what it cannot read
// it says so, and never with the connection password.
func TestOpenFieldKeysDBThatCannotBeReadKeepsThePassword(t *testing.T) {
	const secret = "s3cretpassword"

	for name, url := range map[string]string{
		"MariaDB":            "mariadb://u:" + secret + "@127.0.0.1:1/db",
		"MySQL unreachable":  "mysql://u:" + secret + "@127.0.0.1:1/db",
		"SQL Server":         "sqlserver://u:" + secret + "@127.0.0.1:1?database=db",
		"libSQL unreachable": "http://127.0.0.1:1?authToken=" + secret,
		"Postgres":           "postgres://u:" + secret + "@127.0.0.1:1/db?connect_timeout=2",
		"Postgres garbage":   "postgres://u:" + secret + "@%zz",
	} {
		t.Run(name, func(t *testing.T) {
			src, skip := openFieldKeysDB(context.Background(), "unused", url)
			if src != nil || skip == "" {
				t.Fatalf("got %v %q", src, skip)
			}

			if strings.Contains(skip, secret) {
				t.Errorf("the password is in %q", skip)
			}
		})
	}
}

func TestOpenFieldKeysSQLiteIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.db")

	if src, skip := openFieldKeysDB(context.Background(), path, ""); src != nil || !strings.Contains(skip, "no database") {
		t.Fatalf("a missing file: %v %q", src, skip)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the check created the database")
	}

	garbage := filepath.Join(dir, "garbage.db")
	if err := os.WriteFile(garbage, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}

	if src, skip := openFieldKeysDB(context.Background(), garbage, ""); src != nil || !strings.Contains(skip, "cannot read") {
		t.Fatalf("a damaged file: %v %q", src, skip)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec("CREATE TABLE other (a)"); err != nil {
		t.Fatal(err)
	}

	src, skip := openFieldKeysDB(context.Background(), path, "")
	if skip != "" || src.hasTable {
		t.Fatalf("a database without the table: %q", skip)
	}
	defer src.db.Close()

	if _, err := src.db.Exec("CREATE TABLE written (a)"); err == nil {
		t.Error("the check can write")
	}
}
