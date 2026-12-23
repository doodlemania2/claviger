package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// Fork-local (Claviger #106).

// brokenCatalogServer speaks enough of the libSQL protocol (Hrana over HTTP) to
// connect and answer SELECT 1. Every other statement gets the catalog answer:
// an error, or no rows when catalogErr is empty.
func brokenCatalogServer(t *testing.T, catalogErr string) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Requests []struct {
				Type string `json:"type"`
				Stmt struct {
					SQL string `json:"sql"`
				} `json:"stmt"`
			} `json:"requests"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		results := []any{}
		for _, req := range in.Requests {
			rows := []any{}
			if req.Stmt.SQL == "SELECT 1" {
				rows = append(rows, []any{map[string]any{"type": "integer", "value": "1"}})
			} else if req.Type == "execute" && catalogErr != "" {
				results = append(results, map[string]any{"type": "error", "error": map[string]any{"message": catalogErr}})
				continue
			}
			response := map[string]any{"type": req.Type}
			if req.Type == "execute" {
				response["result"] = map[string]any{"cols": []any{map[string]any{"name": "c"}}, "rows": rows, "affected_row_count": 0}
			}
			results = append(results, map[string]any{"type": "ok", "response": response})
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"baton": nil, "base_url": nil, "results": results})
	}))
	t.Cleanup(srv.Close)

	return srv.URL
}

func checkKeysAt(t *testing.T, dbURL string) string {
	t.Helper()

	msg, err := CheckFieldKeys(context.Background(), t.TempDir(), "", func(name string) string {
		if name == core.DBURLEnv {
			return dbURL
		}
		return ""
	})
	// an error is printed as "keys check: FAILED", which stops a rollout
	if err != nil {
		t.Fatalf("expected the check to fail open, got the error %v", err)
	}

	return msg
}

func TestKeysCheckCatalogErrorIsNotAMissingTable(t *testing.T) {
	msg := checkKeysAt(t, brokenCatalogServer(t, "catalog unavailable"))
	if !strings.HasPrefix(msg, "skipped (") || !strings.Contains(msg, "catalog unavailable") {
		t.Fatalf("expected the catalog error to be reported, got %q", msg)
	}

	// the same server with a readable, empty catalog
	msg = checkKeysAt(t, brokenCatalogServer(t, ""))
	if !strings.Contains(msg, "no encrypted fields") {
		t.Fatalf("expected no encrypted fields, got %q", msg)
	}
}

func TestKeysCheckRefusesMariaDB(t *testing.T) {
	// nothing listens on port 1: the scheme is refused before connecting
	msg := checkKeysAt(t, "MariaDB://user:s3cret@127.0.0.1:1/db")
	if !strings.HasPrefix(msg, "skipped (") || !strings.Contains(msg, "MariaDB is not supported") {
		t.Fatalf("expected MariaDB to be refused, got %q", msg)
	}
	if strings.Contains(msg, "s3cret") {
		t.Fatalf("the message leaks the password: %q", msg)
	}
}

// The check may run while the app uses the database, so its connection cannot
// write (libSQL and SQL Server have no read-only session).
func TestKeysCheckConnectionIsReadOnly(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	if app.PostgresURL() == "" && core.DialectOf(app).Name() == dialect.SQLiteName {
		// the file is opened immutable, which does not see the WAL
		if _, err := app.NonconcurrentDB().NewQuery("PRAGMA wal_checkpoint(TRUNCATE)").Execute(); err != nil {
			t.Fatal(err)
		}
	}

	src, skip := openFieldKeysDB(context.Background(), filepath.Join(app.DataDir(), "data.db"), app.PostgresURL())
	if skip != "" {
		t.Fatal(skip)
	}
	defer src.db.Close()

	if !src.hasTable {
		t.Fatal("expected the field keys table to be found")
	}

	_, err = src.db.Exec("DELETE FROM _params")
	switch name := core.DialectOf(app).Name(); name {
	case dialect.LibSQLName, dialect.MSSQLName:
		t.Logf("%s has no read-only session", name)
	default:
		if err == nil {
			t.Fatal("expected the write to be refused")
		}
	}
}
