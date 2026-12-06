package apis_test

import (
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local (Claviger #155): which collections advertise sign-up to a guest.

func guestCollection(t *testing.T, app core.App, newFn func(string, ...string) *core.Collection, name string, rule *string) *core.Collection {
	t.Helper()

	c := newFn(name)
	c.Fields.Add(&core.TextField{Name: "nick"})

	if err := app.Save(c); err != nil {
		t.Fatal(err)
	}

	// set after the save: the collection validator would refuse the broken rules
	c.CreateRule = rule

	return c
}

func TestGuestCanCreateFollowsTheCreateRule(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	for _, c := range []struct {
		name string
		rule *string
		want bool
	}{
		{"null rule is superusers only", nil, false},
		{"empty rule is open", types.Pointer(""), true},
		{"a rule a guest passes (no auth)", types.Pointer(`@request.auth.id = ""`), true},
		{"a rule that needs a signed-in user", types.Pointer(`@request.auth.id != ""`), false},
		{"a rule that reads the method", types.Pointer(`@request.method = "POST"`), true},
		{"a rule on the new record's empty field", types.Pointer(`nick = ""`), true},
		{"a rule on the new record's empty field, negated", types.Pointer(`nick != ""`), false},
		{"a rule that depends on submitted data", types.Pointer(`@request.body.nick = "x"`), false},
		{"a rule that does not build", types.Pointer(`nosuchfield = 1`), false},
		{"a rule on a collection that does not exist", types.Pointer(`@collection.nosuchcollection.id = ""`), false},
	} {
		col := guestCollection(t, app, core.NewAuthCollection, "guestauth", c.rule)

		if got := apis.GuestCanCreate(app, col); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}

		if err := app.Delete(col); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGuestCanCreateIgnoresWhatCannotSignUp(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	open := types.Pointer("")

	// not an auth collection, even with an open rule
	base := guestCollection(t, app, core.NewBaseCollection, "guestbase", open)
	if apis.GuestCanCreate(app, base) {
		t.Error("a base collection has no sign-up")
	}

	// the superusers collection is never open to guests, whatever its rule says
	su, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatal(err)
	}

	su.CreateRule = open

	if apis.GuestCanCreate(app, su) {
		t.Error("superusers are never advertised")
	}

	if apis.GuestCanCreate(app, nil) {
		t.Error("no collection")
	}
}
