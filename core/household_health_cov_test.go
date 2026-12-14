package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// The health fields of a household member row are withheld per reader (TDP-1047).
func TestHouseholdHealthFieldsEnrich(t *testing.T) {
	w := newHHWorld(t)
	app := w.f.app

	enrich := func(row *core.Record, info *core.RequestInfo) map[string]any {
		t.Helper()

		// the row is loaded fresh each time: Hide is sticky on an instance
		row = w.reload(t, row)

		e := new(core.RecordEnrichEvent)
		e.App = app
		e.Record = row
		e.RequestInfo = info

		if err := app.OnRecordEnrich(core.CollectionNameHouseholdMembers).Trigger(e); err != nil {
			t.Fatal(err)
		}

		return row.PublicExport()
	}

	seesHealth := func(m map[string]any) bool {
		_, b := m["birthDate"]
		_, a := m["allergies"]
		_, md := m["medical"]

		if b != a || a != md {
			t.Fatalf("the health fields must be shown or hidden together: %v", m)
		}

		return b
	}

	as := func(user string) *core.RequestInfo {
		return &core.RequestInfo{Auth: w.users[user], Context: core.RequestInfoContextDefault}
	}

	su := core.NewRecord(mustCol(t, app, core.CollectionNameSuperusers))
	su.SetEmail("hh-su@x.test")
	su.SetPassword("password123")
	mustSave(t, app, su)

	for _, tc := range []struct {
		name string
		row  *core.Record
		info *core.RequestInfo
		want bool
	}{
		{"no request at all fails closed", w.kid1, nil, false},
		{"a guest", w.kid1, &core.RequestInfo{Context: core.RequestInfoContextDefault}, false},
		{"a superuser", w.kid1, &core.RequestInfo{Auth: su, Context: core.RequestInfoContextDefault}, true},
		{"the person themself", w.yanM, as("yan"), true},
		{"another adult of the household who is no guardian", w.mixM, as("yan"), false},
		{"an active guardian", w.kid1, as("mix"), true},
		{"the other guardian", w.kid1, as("ned"), true},
		{"staff of the org", w.kid1, as("pat"), true},
		{"registrar tagged staff", w.kid1, as("zed"), true},
		{"a guardian of another household", w.kid1, as("qed"), false},
		{"an admin of an ancestor org that is no staff", w.kid1, as("ann"), false},
	} {
		if got := seesHealth(enrich(tc.row, tc.info)); got != tc.want {
			t.Errorf("%s: health fields visible = %v, want %v", tc.name, got, tc.want)
		}
	}

	// a row whose household cannot be found is hidden from everybody but themself
	orphan := w.reload(t, w.kid1)
	orphan.Set("household", "nosuchhousehold")

	e := new(core.RecordEnrichEvent)
	e.App = app
	e.Record = orphan
	e.RequestInfo = as("mix")

	if err := app.OnRecordEnrich(core.CollectionNameHouseholdMembers).Trigger(e); err != nil {
		t.Fatal(err)
	}

	if seesHealth(orphan.PublicExport()) {
		t.Error("a guardian saw the health fields of a row without a household")
	}
}
