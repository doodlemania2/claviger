package core_test

import "testing"

// Security audit 2, A2-8: a check-in event stays in its org. The template's
// update rule looks at the stored row only.
func TestA2CheckinEventCannotMoveToAnotherOrg(t *testing.T) {
	w := newPickupWorld(t)

	w.event.Set("org", w.other.Id)
	if err := w.f.app.Save(w.event); err == nil {
		t.Error("the event moved into another org")
	}

	ev := w.reload(t, w.event)
	ev.Set("name", "Sunday 11:00")
	if err := w.f.app.Save(ev); err != nil {
		t.Errorf("an ordinary edit: %v", err)
	}
}
