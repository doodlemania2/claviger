package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-9: the copy hook covers installs whose update rule was
// written before the fix.
func TestA2HouseholdCopyRefusesAnotherPerson(t *testing.T) {
	w := newHHWorld(t)
	core.BindHouseholdCopy(w.f.app, "hh_notes", core.HouseholdRuleOpts{})

	n1 := w.noteAbout(t, w.kid1)
	n1.Set("member", w.kid2.Id)
	if err := w.f.app.Save(n1); err == nil {
		t.Error("the record moved to a child of another household")
	}

	n1 = w.reload(t, n1)
	n1.Set("note", "edited")
	if err := w.f.app.Save(n1); err != nil {
		t.Errorf("an ordinary edit: %v", err)
	}
}
