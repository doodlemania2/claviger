package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-9: a guardian must not turn a record about their own
// child into one about another household's child with an update.
func TestA2HouseholdRuleSetUpdateCannotMoveToAnotherPerson(t *testing.T) {
	w := newHHWorld(t)
	n1 := w.noteAbout(t, w.kid1)

	can := func(body map[string]any) bool {
		t.Helper()

		ok, err := w.f.app.CanAccessRecord(n1, &core.RequestInfo{
			Auth: w.users["mix"], Context: core.RequestInfoContextDefault, Body: body,
		}, w.note.UpdateRule)
		if err != nil {
			t.Fatal(err)
		}

		return ok
	}

	if can(map[string]any{"member": w.kid2.Id}) {
		t.Error("a guardian of H1 moved the record to a child of H2")
	}
	if can(map[string]any{"household": w.h2.Id}) {
		t.Error("a guardian of H1 moved the record to H2")
	}
	if !can(map[string]any{"note": "edited"}) || !can(map[string]any{"note": "edited", "member": w.kid1.Id, "household": w.h1.Id}) {
		t.Error("an ordinary edit must stay possible")
	}
}
