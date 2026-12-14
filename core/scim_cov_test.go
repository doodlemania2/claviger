package core_test

import (
	"slices"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// SCIM provisioning of accounts, memberships and groups (TDP-1047).

func sp(s string) *string { return &s }

func TestSCIMCreateUserAccountBranches(t *testing.T) {
	w := newTrWorld(t)

	// a new email: SCIM makes a verified account with a name and owns it
	member, user, err := core.SCIMCreateUser(w.app, w.ctx, w.org1, core.SCIMUserAttrs{
		UserName: sp("Newbie@X.test"), GivenName: sp("Ada"), FamilyName: sp("Lovelace"), ExternalId: sp("ext-1"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if !user.Verified() || user.Email() != "newbie@x.test" {
		t.Fatalf("account: verified=%v email=%q", user.Verified(), user.Email())
	}

	if user.GetString("name") != "Ada Lovelace" {
		t.Fatalf("name: %q", user.GetString("name"))
	}

	if member.GetString("source") != core.OrgSourceSCIM || !member.GetBool("scimCreated") || member.GetString("externalId") != "ext-1" {
		t.Fatalf("membership: %s %v %s", member.GetString("source"), member.GetBool("scimCreated"), member.GetString("externalId"))
	}

	if !core.SCIMOwnsAccount(w.app, member, user) {
		t.Fatal("SCIM made the account and no other org uses it")
	}

	// a manual membership never owns the account, nor does a linked one
	bobM, _ := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id)
	if core.SCIMOwnsAccount(w.app, bobM, w.bob) {
		t.Fatal("a manual membership owns nothing")
	}

	// the same account in a second org: nobody owns it exclusively any more
	w.addMember(t, w.org2, user, core.OrgRoleMember, core.OrgStatusActive)

	if core.SCIMOwnsAccount(w.app, member, user) {
		t.Fatal("an account used by two orgs is not owned by one of them")
	}

	// link an existing verified account: not created by SCIM
	bob, _ := w.app.FindRecordById("users", w.bob.Id)
	bob.SetVerified(true)
	mustSave(t, w.app, bob)

	linked, lu, err := core.SCIMCreateUser(w.app, w.ctx, w.org2, core.SCIMUserAttrs{UserName: sp("bob@x.test"), DisplayName: sp("Bob B")})
	if err != nil {
		t.Fatal(err)
	}

	if linked.GetBool("scimCreated") || core.SCIMOwnsAccount(w.app, linked, lu) {
		t.Fatal("a linked account must not be flagged as created by SCIM")
	}

	if lu.GetString("name") != "Bob B" {
		t.Fatalf("an empty name is filled from SCIM, got %q", lu.GetString("name"))
	}

	// an existing name is never overwritten
	carolU, _ := w.app.FindRecordById("users", w.carol.Id)
	carolU.SetVerified(true)
	carolU.Set("name", "Carol Own")
	mustSave(t, w.app, carolU)

	_, cu, err := core.SCIMCreateUser(w.app, w.ctx, w.org2, core.SCIMUserAttrs{UserName: sp("carol@x.test"), DisplayName: sp("Carol Idp")})
	if err != nil {
		t.Fatal(err)
	}

	if cu.GetString("name") != "Carol Own" {
		t.Fatalf("the user's own name was overwritten: %q", cu.GetString("name"))
	}
}

func TestSCIMCreateUserRefusals(t *testing.T) {
	w := newTrWorld(t)

	scimStatus := func(err error) int {
		t.Helper()

		se := core.AsSCIMError(err)
		if se == nil {
			t.Fatalf("not a SCIM error: %v", err)
		}

		return se.Status
	}

	create := func(a core.SCIMUserAttrs) error {
		_, _, err := core.SCIMCreateUser(w.app, w.ctx, w.org1, a)

		return err
	}

	if s := scimStatus(create(core.SCIMUserAttrs{})); s != 400 {
		t.Errorf("no userName: %d", s)
	}

	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("not-an-email")})); s != 400 {
		t.Errorf("bad email: %d", s)
	}

	// an existing account whose address nobody proved cannot be linked
	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("dora@x.test")})); s != 409 {
		t.Errorf("unverified account: %d", s)
	}

	// already a member
	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("bob@x.test")})); s != 409 {
		t.Errorf("already a member: %d", s)
	}

	if _, _, err := core.SCIMCreateUser(w.app, w.ctx, w.org1, core.SCIMUserAttrs{UserName: sp("first@x.test"), ExternalId: sp("same")}); err != nil {
		t.Fatal(err)
	}

	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("second@x.test"), ExternalId: sp("same")})); s != 409 {
		t.Errorf("duplicate externalId: %d", s)
	}

	// a required field SCIM cannot fill: the collection refuses to store the account
	users := mustCol(t, w.app, "users")
	users.Fields.Add(&core.TextField{Name: "nick", Required: true})
	mustSave(t, w.app, users)

	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("longname@x.test"), DisplayName: sp("Long Name")})); s != 400 {
		t.Errorf("unstorable account: %d", s)
	}

	if u, err := w.app.FindAuthRecordByEmail("users", "longname@x.test"); err == nil && u != nil {
		t.Error("a refused provisioning left an account behind")
	}

	// the same for the name of an account that is only linked
	dora, _ := w.app.FindRecordById("users", w.dora.Id)
	dora.SetVerified(true)
	dora.Set("nick", "d")
	mustSave(t, w.app, dora)

	if _, err := w.app.DB().NewQuery("UPDATE users SET nick = '' WHERE id = {:id}").Bind(map[string]any{"id": w.dora.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if s := scimStatus(create(core.SCIMUserAttrs{UserName: sp("dora@x.test"), DisplayName: sp("Dora D")})); s != 400 {
		t.Errorf("unstorable name on a linked account: %d", s)
	}

	if _, err := core.FindOrgMember(w.app, w.org1.Id, w.dora.Id); err == nil {
		t.Error("a refused link left a membership behind")
	}
}

func TestSCIMGroupsGrantAndTakeBack(t *testing.T) {
	w := newTrWorld(t)
	owner := w.actor(w.alice, w.org1)

	if err := core.UpdateSCIMSettings(w.app, w.ctx, owner, w.org1, core.SCIMSettings{
		DefaultRole: core.OrgRoleMember, GroupRoles: map[string]string{"Admins": core.OrgRoleAdmin, "Helpers": core.OrgRoleAdmin},
	}); err != nil {
		t.Fatal(err)
	}

	tags := func(userId string) []string {
		m, err := core.FindOrgMember(w.app, w.org1.Id, userId)
		if err != nil {
			t.Fatal(err)
		}

		return core.OrgTagNames(w.app, m)
	}

	role := func(userId string) string {
		m, _ := core.FindOrgMember(w.app, w.org1.Id, userId)

		return m.GetString("role")
	}

	// an ordinary group: the name becomes a tag, and goes again on leaving
	choir, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Choir"), nil, &[]string{w.bob.Id})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(tags(w.bob.Id), "Choir") {
		t.Fatalf("joining did not tag: %v", tags(w.bob.Id))
	}

	if _, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, choir, nil, nil, &[]string{}); err != nil {
		t.Fatal(err)
	}

	if slices.Contains(tags(w.bob.Id), "Choir") {
		t.Fatalf("leaving did not take the tag back: %v", tags(w.bob.Id))
	}

	// a group named like a pastoral tag never hands one out ...
	clergy, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp(core.PastoralTagClergy), nil, &[]string{w.bob.Id})
	if err != nil {
		t.Fatal(err)
	}

	if slices.Contains(tags(w.bob.Id), core.PastoralTagClergy) {
		t.Fatal("an IdP group minted a pastoral reader")
	}

	// ... and never takes back one an owner gave
	bobM, _ := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id)
	if _, err := core.UpdateOrgMember(w.app, w.ctx, owner, w.org1, bobM, core.OrgMemberPatch{Tags: &[]string{core.PastoralTagClergy}}); err != nil {
		t.Fatal(err)
	}

	if err := core.SCIMDeleteGroup(w.app, w.ctx, w.org1, clergy); err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(tags(w.bob.Id), core.PastoralTagClergy) {
		t.Fatal("deleting a group named like a pastoral tag took the owner's grant away")
	}

	// a group mapped to a role raises the role, and leaving it drops back to the next best or the default
	admins, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Admins"), nil, &[]string{w.bob.Id})
	if err != nil {
		t.Fatal(err)
	}

	if role(w.bob.Id) != core.OrgRoleAdmin {
		t.Fatalf("the mapped role was not applied: %s", role(w.bob.Id))
	}

	helpers, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Helpers"), nil, &[]string{w.bob.Id})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, admins, nil, nil, &[]string{}); err != nil {
		t.Fatal(err)
	}

	if role(w.bob.Id) != core.OrgRoleAdmin {
		t.Fatalf("another mapped group still grants admin: %s", role(w.bob.Id))
	}

	if err := core.SCIMDeleteGroup(w.app, w.ctx, w.org1, helpers); err != nil {
		t.Fatal(err)
	}

	if role(w.bob.Id) != core.OrgRoleMember {
		t.Fatalf("with no mapped group left the default role applies: %s", role(w.bob.Id))
	}

	// the owner is never demoted by a group
	ownerGroup, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Admins2"), nil, &[]string{w.alice.Id})
	if err != nil {
		t.Fatal(err)
	}

	_ = ownerGroup

	if role(w.alice.Id) != core.OrgRoleOwner {
		t.Fatal("a group changed the owner's role")
	}

	// refusals
	if _, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Newgroup"), nil, &[]string{"nosuchuser00000"}); core.AsSCIMError(err) == nil || core.AsSCIMError(err).Status != 400 {
		t.Fatalf("an unknown member: %v", err)
	}

	if _, err := core.SCIMSaveGroup(w.app, w.ctx, w.org1, nil, sp("Admins"), nil, nil); core.AsSCIMError(err) == nil || core.AsSCIMError(err).Status != 409 {
		t.Fatalf("a duplicate name: %v", err)
	}
}
