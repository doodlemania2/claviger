package core_test

import (
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// An install without the audit log still graduates a minor, and writes nothing
// (TDP-1047); with it the entry carries the age and the org.
func TestHouseholdGraduationAuditIsOptional(t *testing.T) {
	later := time.Now().AddDate(9, 0, 0)

	// with the log: one entry naming the household, the age and the org
	w := newHHWorld(t)

	rep, err := core.RunHouseholdGraduation(w.f.app, w.ctx, later)
	if err != nil || rep.Graduated != 1 {
		t.Fatalf("with audit: %+v %v", rep, err)
	}

	rows, err := w.f.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action={:a}", "", 0, 0, dbx.Params{"a": core.AuditActionHouseholdGraduated})
	if err != nil || len(rows) != 1 {
		t.Fatalf("want one graduation entry, got %d %v", len(rows), err)
	}

	meta := toJSON(t, rows[0].Get("meta"))
	for _, want := range []string{w.h1.Id, w.P.Id, `"graduationAge"`} {
		if !strings.Contains(meta, want) {
			t.Fatalf("meta lacks %s: %s", want, meta)
		}
	}

	// without the log
	w2 := newHHWorld(t)
	app := w2.f.app

	if _, err := app.DB().NewQuery("UPDATE {{_collections}} SET [[name]] = [[name]] || '_gone' WHERE [[name]] = {:n}").
		Bind(dbx.Params{"n": core.CollectionNameAuditLog}).Execute(); err != nil {
		t.Fatal(err)
	}

	if err := app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	rep, err = core.RunHouseholdGraduation(app, w2.ctx, later)
	if err != nil || rep.Graduated != 1 {
		t.Fatalf("without audit: %+v %v", rep, err)
	}

	if w2.reload(t, w2.kid1).GetBool("isMinor") {
		t.Fatal("the minor did not graduate without the audit log")
	}

	var n int
	if err := app.DB().NewQuery("SELECT COUNT(*) FROM {{" + core.CollectionNameAuditLog + "}} WHERE [[action]] = {:a}").
		Bind(dbx.Params{"a": core.AuditActionHouseholdGraduated}).Row(&n); err != nil {
		t.Fatal(err)
	}

	if n != 0 {
		t.Fatalf("an entry was written without an audit collection: %d", n)
	}
}
