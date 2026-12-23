package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// The takeover of an account that is the last owner of an org must not fail: it
// would fail on every try and lock the real owner of the address out.
func TestA2TakeoverOfALastOwner(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "squatter@x.test")
	org := tkSeed(t, app, core.CollectionNameOrgs, map[string]any{"name": "Squat", "slug": "a2-squat"})
	tkSeed(t, app, core.CollectionNameOrgMembers, map[string]any{"org": org.Id, "user": u.Id, "role": "owner", "status": "active"})

	if err := core.RemoveSquatterMemberships(app, u); err != nil {
		t.Fatalf("the takeover fails for good: %v", err)
	}
	if n := tkCount(t, app, core.CollectionNameOrgMembers, "user", u.Id); n != 0 {
		t.Errorf("%d membership(s) survived", n)
	}
}
