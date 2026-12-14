package core_test

import (
	"context"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// The grant of a pastoral tag is judged when the invitation is created, not
// when it is accepted (TDP-1047).
func TestInvitationPastoralTagIsJudgedAtCreation(t *testing.T) {
	f := newOrgFixture(t)
	ctx := context.Background()
	carol := f.newUser(t, "carol@x.test", true)
	f.addMember(t, f.org1, carol, "admin", "active")

	// an admin cannot invite somebody with a pastoral tag
	_, _, err := core.CreateInvitation(f.app, ctx, f.actor(t, f.org1, carol), f.org1,
		core.InvitationInput{Email: "p1@x.test", Tags: []string{core.PastoralTagClergy}})
	wantInvErr(t, err, 403)

	// nobody but a superuser grants break-glass
	_, _, err = core.CreateInvitation(f.app, ctx, f.actor(t, f.org1, f.alice), f.org1,
		core.InvitationInput{Email: "p2@x.test", Tags: []string{core.PastoralTagBreakGlass}})
	wantInvErr(t, err, 403)

	if rows, _ := f.app.FindAllRecords(core.CollectionNameInvitations); len(rows) != 0 {
		t.Fatalf("a refused invitation was stored: %d", len(rows))
	}

	// an owner may, and an admin may add an ordinary tag
	inv, _, err := core.CreateInvitation(f.app, ctx, f.actor(t, f.org1, f.alice), f.org1,
		core.InvitationInput{Email: "p3@x.test", Tags: []string{core.PastoralTagClergy}})
	if err != nil {
		t.Fatal(err)
	}

	if len(inv.GetStringSlice("tags")) != 1 {
		t.Fatalf("the owner's tag was not stored: %v", inv.Get("tags"))
	}

	if _, _, err := core.CreateInvitation(f.app, ctx, f.actor(t, f.org1, carol), f.org1,
		core.InvitationInput{Email: "p4@x.test", Tags: []string{"choir"}}); err != nil {
		t.Fatal(err)
	}
}
