//go:build postgres

package pgtests

import (
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
)

// Every kind of column can carry a plain and a unique index, and an UPDATE
// reports the rows that it matched, also when it changes no value (the
// compare-and-swap updates rely on that count).
func TestIndexesAndAffectedRows(t *testing.T) {
	app := newApp(t)

	col := core.NewBaseCollection("indexed")
	col.Fields.Add(
		&core.TextField{Name: "code"},
		&core.NumberField{Name: "n"},
		&core.SelectField{Name: "tags", Values: []string{"a", "b", "c"}, MaxSelect: 3},
	)
	col.AddIndex("idx_indexed_code", true, "code", "")
	col.AddIndex("idx_indexed_n", false, "n", "")
	col.AddIndex("idx_indexed_tags", false, "tags", "")
	col.AddIndex("idx_indexed_tags_n", true, "tags, n", "")
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	// the codes share more than the 191 characters that a MySQL prefix key holds
	long := strings.Repeat("x", 300)
	save := func(code string, n int) error {
		r := core.NewRecord(col)
		r.Set("code", code)
		r.Set("n", n)
		r.Set("tags", []string{"a", "b"})
		return app.Save(r)
	}
	for i, suffix := range []string{"1", "2", "3"} {
		if err := save(long+suffix, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := save(long+"1", 9); err == nil || !strings.Contains(err.Error(), "code") {
		t.Fatalf("a duplicate code: %v", err)
	}
	if err := save("other", 1); err == nil {
		t.Fatal("a duplicate (tags, n) must be refused")
	}

	res, err := app.DB().Update("indexed", dbx.Params{"n": 1}, dbx.HashExp{"n": 1}).Execute()
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("an update that changes nothing matched %d rows, expected 1", n)
	}

	if core.DialectOf(app).Name() == dialect.MySQLName {
		assertMySQLUsesIndex(t, app, "SELECT * FROM `indexed` WHERE `code` = {:v}", "idx_indexed_code")
		assertMySQLUsesIndex(t, app, "SELECT * FROM `users` WHERE `email` = {:v}", "email")
	}
}

func assertMySQLUsesIndex(t *testing.T, app core.App, query, index string) {
	t.Helper()

	row := dbx.NullStringMap{}
	if err := app.DB().NewQuery("EXPLAIN " + query).Bind(dbx.Params{"v": "x"}).One(row); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(row["possible_keys"].String, index) {
		t.Fatalf("%s does not use an index: %v", query, row)
	}
}
