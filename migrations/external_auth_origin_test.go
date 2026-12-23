package migrations_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

func TestExternalAuthOriginMigration(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	var mig *core.Migration

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1780090800_add_external_auth_origin.go" {
			mig = m
		}
	}

	if mig == nil {
		t.Fatal("the migration is not registered")
	}

	if err := app.RunInTransaction(mig.Down); err != nil {
		t.Fatal(err)
	}

	if _, err := app.NonconcurrentDB().Delete(core.CollectionNameExternalAuths, nil).Execute(); err != nil {
		t.Fatal(err)
	}

	col, _ := app.FindCollectionByNameOrId(core.CollectionNameExternalAuths)
	if col.Fields.GetByName("origin") != nil {
		t.Fatal("down left the field behind")
	}

	now := time.Now().UTC()
	add := func(id, collection, record, provider string, age time.Duration) {
		t.Helper()

		at, _ := types.ParseDateTime(now.Add(-age))
		if _, err := app.NonconcurrentDB().Insert(core.CollectionNameExternalAuths, dbx.Params{
			"id": id, "collectionRef": collection, "recordRef": record, "provider": provider, "providerId": id,
			"created": at.String(), "updated": at.String(),
		}).Execute(); err != nil {
			t.Fatal(err)
		}
	}

	add("b-second", "col1", "ann", "google", time.Hour)
	add("c-first", "col1", "ann", "apple", 48*time.Hour)
	add("z-tie", "col1", "bob", "google", time.Hour)
	add("a-tie", "col1", "bob", "apple", time.Hour)
	add("o-other", "col2", "ann", "apple", time.Minute) // the same id in another collection

	if err := app.RunInTransaction(mig.Up); err != nil {
		t.Fatal(err)
	}

	check := func(want map[string]string) {
		t.Helper()

		for id, origin := range want {
			r, err := app.FindRecordById(core.CollectionNameExternalAuths, id)
			if err != nil {
				t.Fatal(err)
			}

			if got := r.GetString("origin"); got != origin {
				t.Errorf("%s: origin %q, want %q", id, got, origin)
			}
		}
	}

	want := map[string]string{"c-first": "existing", "b-second": "", "a-tie": "existing", "z-tie": "", "o-other": "existing"}
	check(want)

	col, _ = app.FindCollectionByNameOrId(core.CollectionNameExternalAuths)
	if f := col.Fields.GetByName("origin"); f == nil || !f.GetHidden() || !f.GetSystem() {
		t.Fatal("the field is not a hidden system field")
	}

	// a link made afterwards is not marked, also when the migration runs again
	add("n-later", "col1", "cyd", "apple", time.Minute)
	want["n-later"] = ""

	if err := app.RunInTransaction(mig.Up); err != nil {
		t.Fatal(err)
	}

	check(want)
}

// The table can have millions of rows: no query may ask for all of them.
func TestExternalAuthOriginMigrationWorksInBatches(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	var mig *core.Migration

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1780090800_add_external_auth_origin.go" {
			mig = m
		}
	}

	if err := app.RunInTransaction(mig.Down); err != nil {
		t.Fatal(err)
	}

	const accounts = 1201 // more than two batches; ids in no useful order

	now := time.Now().UTC()

	for i := range accounts {
		for n, provider := range []string{"apple", "google"} {
			// every second account has its older link under the higher id
			at, _ := types.ParseDateTime(now.Add(-time.Duration(1+(i+n)%2) * time.Hour))

			if _, err := app.NonconcurrentDB().Insert(core.CollectionNameExternalAuths, dbx.Params{
				"id": fmt.Sprintf("%d-%05d", n, (i*7919)%accounts), "collectionRef": "col1", "recordRef": fmt.Sprintf("r%05d", i),
				"provider": provider, "providerId": fmt.Sprintf("p%05d", i), "created": at.String(), "updated": at.String(),
			}).Execute(); err != nil {
				t.Fatal(err)
			}
		}
	}

	db, ok := app.NonconcurrentDB().(*dbx.DB)
	if !ok {
		t.Fatal("no db")
	}

	old, selects := db.QueryLogFunc, 0
	db.QueryLogFunc = func(_ context.Context, _ time.Duration, query string, _ *sql.Rows, _ error) {
		query = strings.ReplaceAll(query, `"`, "`") // PostgreSQL

		if strings.HasPrefix(query, "SELECT") && strings.Contains(query, "FROM `_externalAuths`") {
			selects++

			if !strings.Contains(query, "LIMIT") && !strings.Contains(query, "`recordRef` IN (") && !strings.Contains(query, "`recordRef`=") {
				t.Errorf("reads the whole table: %s", query)
			}
		}
	}

	err = app.RunInTransaction(mig.Up)
	db.QueryLogFunc = old

	if err != nil || selects < 3 {
		t.Fatalf("%v, %d reads seen", err, selects)
	}

	var marked []struct {
		Record  string         `db:"recordRef"`
		Created types.DateTime `db:"created"`
	}

	if err := app.DB().Select("recordRef", "created").From(core.CollectionNameExternalAuths).
		Where(dbx.HashExp{"origin": "existing", "collectionRef": "col1"}).All(&marked); err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for _, m := range marked {
		seen[m.Record] = true

		if now.Sub(m.Created.Time()) < 90*time.Minute {
			t.Fatalf("the newer link of %s is marked", m.Record)
		}
	}

	if len(marked) != accounts || len(seen) != accounts {
		t.Fatalf("%d links of %d accounts marked, want %d", len(marked), len(seen), accounts)
	}
}
