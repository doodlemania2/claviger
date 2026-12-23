package migrations_test

import (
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
