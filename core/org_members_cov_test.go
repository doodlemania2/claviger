package core_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Changed-line coverage of the member-management guards (TDP-1047): the
// refusals of AddOrgMember, UpdateOrgMember and the pastoral-tag policy.

func covUser(t *testing.T, w *trWorld, email string) *core.Record {
	t.Helper()

	users, _ := w.app.FindCollectionByNameOrId("users")
	r := core.NewRecord(users)
	r.SetEmail(email)
	r.SetPassword("password123")
	mustSave(t, w.app, r)

	return r
}

func TestAddOrgMemberRefusals(t *testing.T) {
	w := newTrWorld(t)
	newcomer := covUser(t, w, "new@x.test")
	admin := w.actor(w.carol, w.org1)
	owner := w.actor(w.alice, w.org1)

	cases := []struct {
		name   string
		actor  *core.OrgActor
		in     core.OrgMemberInput
		status int
	}{
		{"invalid role", owner, core.OrgMemberInput{User: newcomer.Id, Role: "emperor"}, 400},
		{"invalid status", owner, core.OrgMemberInput{User: newcomer.Id, Status: "limbo"}, 400},
		{"role above own", admin, core.OrgMemberInput{User: newcomer.Id, Role: core.OrgRoleOwner}, 403},
		{"unknown user", owner, core.OrgMemberInput{User: "nosuchuser00000"}, 404},
		{"already a member", owner, core.OrgMemberInput{User: w.bob.Id}, 409},
		{"admin grants clergy", admin, core.OrgMemberInput{User: newcomer.Id, Tags: []string{core.PastoralTagClergy}}, 403},
		{"owner grants breakglass", owner, core.OrgMemberInput{User: newcomer.Id, Tags: []string{core.PastoralTagBreakGlass}}, 403},
		{"invalid tag", owner, core.OrgMemberInput{User: newcomer.Id, Tags: []string{`bad"tag`}}, 400},
	}

	for _, c := range cases {
		_, err := core.AddOrgMember(w.app, w.ctx, c.actor, w.org1, c.in)
		if err == nil {
			t.Fatalf("%s: expected a refusal", c.name)
		}

		var oe *core.OrgError
		if !errors.As(err, &oe) || oe.Status != c.status {
			t.Errorf("%s: want status %d, got %v", c.name, c.status, err)
		}
	}

	// nothing was created by the refusals
	if _, err := core.FindOrgMember(w.app, w.org1.Id, newcomer.Id); err == nil {
		t.Fatal("a refused add created a membership")
	}
}

func TestAddOrgMemberDefaultsAndPastoralGrant(t *testing.T) {
	w := newTrWorld(t)
	p1, p2 := covUser(t, w, "p1@x.test"), covUser(t, w, "p2@x.test")

	m, err := core.AddOrgMember(w.app, w.ctx, w.actor(w.alice, w.org1), w.org1, core.OrgMemberInput{User: p1.Id})
	if err != nil {
		t.Fatal(err)
	}

	if m.GetString("role") != core.OrgRoleMember || m.GetString("status") != core.OrgStatusActive || m.GetString("source") != core.OrgSourceManual {
		t.Fatalf("defaults not applied: %s %s %s", m.GetString("role"), m.GetString("status"), m.GetString("source"))
	}

	// an owner may grant a pastoral tag to somebody else
	m2, err := core.AddOrgMember(w.app, w.ctx, w.actor(w.alice, w.org1), w.org1,
		core.OrgMemberInput{User: p2.Id, Tags: []string{core.PastoralTagClergy}})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(core.OrgTagNames(w.app, m2), core.PastoralTagClergy) {
		t.Fatal("the owner's grant was not stored")
	}

	// a superuser may grant break-glass; the system actor carries tags unchecked
	su := &core.OrgActor{Superuser: true, Record: w.alice}
	p3 := covUser(t, w, "p3@x.test")
	if _, err := core.AddOrgMember(w.app, w.ctx, su, w.org1, core.OrgMemberInput{User: p3.Id, Tags: []string{core.PastoralTagBreakGlass}}); err != nil {
		t.Fatal(err)
	}

	p4 := covUser(t, w, "p4@x.test")
	if _, err := core.AddOrgMember(w.app, w.ctx, &core.OrgActor{System: true}, w.org1,
		core.OrgMemberInput{User: p4.Id, Source: core.OrgSourceSCIM, ExternalId: "ext-4", Tags: []string{core.PastoralTagClergy}}); err != nil {
		t.Fatal(err)
	}
}

func TestOrgMemberAddedNotice(t *testing.T) {
	w := newTrWorld(t)

	var got []*core.OrgMemberAddedNotice

	orig := core.OrgMemberAddedNotifier
	t.Cleanup(func() { core.OrgMemberAddedNotifier = orig })

	// no notifier wired (a build without the mails package): the add still works
	core.OrgMemberAddedNotifier = nil

	quiet := covUser(t, w, "quiet@x.test")
	if _, err := core.AddOrgMember(w.app, w.ctx, w.actor(w.alice, w.org1), w.org1, core.OrgMemberInput{User: quiet.Id}); err != nil {
		t.Fatal(err)
	}

	core.OrgMemberAddedNotifier = func(_ core.App, n *core.OrgMemberAddedNotice) error {
		got = append(got, n)

		return nil
	}

	add := func(actor *core.OrgActor, email, source string) {
		t.Helper()

		u := covUser(t, w, email)
		if _, err := core.AddOrgMember(w.app, w.ctx, actor, w.org1, core.OrgMemberInput{User: u.Id, Source: source}); err != nil {
			t.Fatal(err)
		}
	}

	// the actor's email stands in when the account has no name
	add(w.actor(w.alice, w.org1), "a1@x.test", "")
	if len(got) != 1 || got[0].AddedBy != "alice@x.test" || got[0].Person.Email() != "a1@x.test" {
		t.Fatalf("notice by email: %+v", got)
	}

	w.alice.Set("name", "Alice A")
	add(w.actor(w.alice, w.org1), "a2@x.test", "")
	if len(got) != 2 || got[1].AddedBy != "Alice A" {
		t.Fatalf("notice by name: %+v", got)
	}

	// system actors and non-manual sources are not announced
	add(&core.OrgActor{System: true}, "a3@x.test", core.OrgSourceSCIM)
	add(w.actor(w.alice, w.org1), "a4@x.test", core.OrgSourceSCIM)

	if len(got) != 2 {
		t.Fatalf("an unannounced add sent a notice: %d", len(got))
	}

	// a superuser without a record has no name to give
	u := covUser(t, w, "a5@x.test")
	if _, err := core.AddOrgMember(w.app, w.ctx, &core.OrgActor{System: false, Superuser: true}, w.org1, core.OrgMemberInput{User: u.Id}); err != nil {
		t.Fatal(err)
	}

	if len(got) != 3 || got[2].AddedBy != "" {
		t.Fatalf("notice without actor record: %+v", got[len(got)-1])
	}

	// a failing notifier never undoes the membership
	core.OrgMemberAddedNotifier = func(core.App, *core.OrgMemberAddedNotice) error { return errors.New("smtp down") }

	u6 := covUser(t, w, "a6@x.test")
	if _, err := core.AddOrgMember(w.app, w.ctx, w.actor(w.alice, w.org1), w.org1, core.OrgMemberInput{User: u6.Id}); err != nil {
		t.Fatal(err)
	}

	if _, err := core.FindOrgMember(w.app, w.org1.Id, u6.Id); err != nil {
		t.Fatal("the membership is gone after a notifier failure")
	}
}

func TestUpdateOrgMemberRefusalsAndTags(t *testing.T) {
	w := newTrWorld(t)
	owner, admin := w.actor(w.alice, w.org1), w.actor(w.carol, w.org1)
	bob, _ := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id)
	alice, _ := core.FindOrgMember(w.app, w.org1.Id, w.alice.Id)
	carol, _ := core.FindOrgMember(w.app, w.org1.Id, w.carol.Id)

	wantStatus := func(name string, err error, status int) {
		t.Helper()

		var oe *core.OrgError
		if !errors.As(err, &oe) || oe.Status != status {
			t.Errorf("%s: want %d, got %v", name, status, err)
		}
	}

	str := func(s string) *string { return &s }
	tags := func(s ...string) *[]string { return &s }

	_, err := core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, bob, core.OrgMemberPatch{Role: str("emperor")})
	wantStatus("invalid role", err, 400)

	_, err = core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, bob, core.OrgMemberPatch{Role: str(core.OrgRoleOwner)})
	wantStatus("role above own", err, 403)

	_, err = core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, bob, core.OrgMemberPatch{Status: str("limbo")})
	wantStatus("invalid status", err, 400)

	_, err = core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, alice, core.OrgMemberPatch{Status: str("suspended")})
	wantStatus("member ranked above", err, 403)

	_, err = core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, carol, core.OrgMemberPatch{Status: str("suspended")})
	wantStatus("own status", err, 403)

	// the same status is not a change
	if _, err := core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, carol, core.OrgMemberPatch{Status: str("active")}); err != nil {
		t.Fatalf("an unchanged own status was refused: %v", err)
	}

	// pastoral tags: an admin cannot grant, an owner cannot grant themself, an owner can grant others
	_, err = core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, bob, core.OrgMemberPatch{Tags: tags(core.PastoralTagCare)})
	wantStatus("admin grants care-team", err, 403)

	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, alice, core.OrgMemberPatch{Tags: tags(core.PastoralTagModerator)})
	wantStatus("owner grants self", err, 403)

	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, bob, core.OrgMemberPatch{Tags: tags(core.PastoralTagBreakGlass)})
	wantStatus("owner grants breakglass", err, 403)

	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, bob, core.OrgMemberPatch{Tags: tags(`bad"tag`)})
	wantStatus("invalid tag", err, 400)

	got, err := core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, bob, core.OrgMemberPatch{
		Tags: tags(core.PastoralTagClergy, "choir"), ExternalId: str("x-1"), Role: str(core.OrgRoleAdmin)})
	if err != nil {
		t.Fatal(err)
	}

	if got.GetString("externalId") != "x-1" || got.GetString("role") != core.OrgRoleAdmin {
		t.Fatalf("patch not applied: %s %s", got.GetString("externalId"), got.GetString("role"))
	}

	if n := core.OrgTagNames(w.app, got); !slices.Contains(n, core.PastoralTagClergy) || !slices.Contains(n, "choir") {
		t.Fatalf("tags: %v", n)
	}

	// a tag the member already carried is not a new grant, even for an admin
	if _, err := core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, got, core.OrgMemberPatch{Tags: tags(core.PastoralTagClergy, "choir", "ushers")}); err != nil {
		t.Fatalf("keeping a carried pastoral tag was refused: %v", err)
	}

	// removing a pastoral tag is not restricted
	if _, err := core.UpdateOrgMember(w.app, w.ctx, admin, w.org1, got, core.OrgMemberPatch{Tags: tags()}); err != nil {
		t.Fatal(err)
	}

	// foreign / archived
	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org2, bob, core.OrgMemberPatch{})
	wantStatus("member of another org", err, 404)

	danaUser := covUser(t, w, "dana@x.test")
	dana := w.addMember(t, w.org1, danaUser, core.OrgRoleMember, core.OrgStatusActive)
	_, err = core.UpdateOrgMember(w.app, w.ctx, w.actor(danaUser, w.org1), w.org1, dana, core.OrgMemberPatch{})
	wantStatus("plain member", err, 403)

	w.org1.Set("archived", true)
	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, bob, core.OrgMemberPatch{})
	wantStatus("archived org", err, 409)

	// a member whose row vanished between the read and the transaction
	w.org1.Set("archived", false)
	ghost := core.NewRecord(w.members)
	ghost.Id = "ghostmember0000"
	ghost.Set("org", w.org1.Id)
	ghost.Set("role", core.OrgRoleMember)
	_, err = core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, ghost, core.OrgMemberPatch{})
	wantStatus("vanished member", err, 404)
}

func TestRemoveOrgMemberGuards(t *testing.T) {
	w := newTrWorld(t)
	bob, _ := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id)
	alice, _ := core.FindOrgMember(w.app, w.org1.Id, w.alice.Id)
	carol, _ := core.FindOrgMember(w.app, w.org1.Id, w.carol.Id)

	want := func(err error, status int) {
		t.Helper()

		var oe *core.OrgError
		if !errors.As(err, &oe) || oe.Status != status {
			t.Errorf("want %d, got %v", status, err)
		}
	}

	want(core.RemoveOrgMember(w.app, w.ctx, w.actor(w.alice, w.org1), w.org2, bob), 404)
	want(core.RemoveOrgMember(w.app, w.ctx, w.actor(w.bob, w.org1), w.org1, carol), 403)
	want(core.RemoveOrgMember(w.app, w.ctx, w.actor(w.carol, w.org1), w.org1, alice), 403)

	liveOwner := w.actor(w.alice, w.org1)
	w.org1.Set("archived", true)
	want(core.RemoveOrgMember(w.app, w.ctx, liveOwner, w.org1, bob), 409)
	w.org1.Set("archived", false)

	// a member may leave on their own
	if err := core.RemoveOrgMember(w.app, w.ctx, w.actor(w.bob, w.org1), w.org1, bob); err != nil {
		t.Fatal(err)
	}

	if _, err := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id); err == nil {
		t.Fatal("the member is still there after leaving")
	}
}

func TestOrgMemberUpdateGuardStampsActiveSince(t *testing.T) {
	w := newTrWorld(t)
	m := w.addMember(t, w.org2, w.bob, core.OrgRoleMember, core.OrgStatusSuspended)

	if w.members.Fields.GetByName("activeSince") == nil {
		t.Skip("no activeSince field")
	}

	m.Set("activeSince", types.DateTime{})
	m.Set("status", core.OrgStatusActive)
	mustSave(t, w.app, m)

	m, _ = w.app.FindRecordById(core.CollectionNameOrgMembers, m.Id)
	if m.GetDateTime("activeSince").IsZero() {
		t.Fatal("activation did not stamp activeSince")
	}
}
