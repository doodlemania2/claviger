package core_test

import (
	"errors"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/hook"
)

// readers is an engine whose DDL commits, with a fixed answer about the views
// that read a collection.
type readers struct {
	views []string
	err   error
}

func (r readers) ViewsReading(dbx.Builder, string) ([]string, error) { return r.views, r.err }

// On such an engine the DROP cannot be undone, so whatever refuses the delete
// has to refuse before it.
func TestDeleteWhereDDLCommitsRefusesBeforeTheDrop(t *testing.T) {
	boom := errors.New("cannot tell")
	refused := errors.New("a hook says no")

	for name, tc := range map[string]struct {
		engine     readers
		unchecked  bool // integrity checks disabled
		hookErr    error
		wantErr    string
		wantExists bool
	}{
		"a view reads it":              {engine: readers{views: []string{"reader"}}, wantErr: "existing view dependency: reader", wantExists: true},
		"the dependencies are unknown": {engine: readers{err: boom}, wantErr: "cannot tell", wantExists: true},
		"a later hook refuses":         {hookErr: refused, wantErr: "a hook says no", wantExists: true},
		"another table of that name":   {engine: readers{views: []string{"unrelated_table"}}},
		"nothing reads it":             {},
		"checks disabled":              {engine: readers{views: []string{"reader"}}, unchecked: true},
	} {
		t.Run(name, func(t *testing.T) {
			app, err := tests.NewTestApp()
			if err != nil {
				t.Fatal(err)
			}
			defer app.Cleanup()

			col := core.NewBaseCollection("victim")
			if err := app.Save(col); err != nil {
				t.Fatal(err)
			}

			view := core.NewViewCollection("reader")
			view.ViewQuery = "select id from victim"
			if err := app.Save(view); err != nil {
				t.Fatal(err)
			}
			// the view itself is not what is tested: SQLite would refuse the drop
			if _, err := app.DB().NewQuery("DROP VIEW reader").Execute(); err != nil {
				t.Fatal(err)
			}

			if tc.unchecked {
				col.IntegrityChecks(false)
			}

			h := &hook.Hook[*core.CollectionEvent]{}
			h.BindFunc(func(e *core.CollectionEvent) error {
				return core.DeleteCollectionDDLLast(e, tc.engine)
			})

			err = h.Trigger(&core.CollectionEvent{App: app, Collection: col}, func(*core.CollectionEvent) error {
				return tc.hookErr
			})

			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}

			if app.HasTable("victim") != tc.wantExists {
				t.Errorf("table exists: %v, want %v", !tc.wantExists, tc.wantExists)
			}
		})
	}
}
