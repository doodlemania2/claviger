package sso_test

import (
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-5: the single sign-on takeover drops the pre-registerer's
// memberships of OTHER orgs and every live recovery code; the membership of the
// connection's own org stays.
func TestA2ProvisionLoginDropsForeignMembershipsAndRecoveryCodes(t *testing.T) {
	t.Parallel()

	env := newCovEnv(t)
	u := env.seedUser(t, "squat@"+covDomain, false)

	save := func(collection string, data map[string]any) {
		t.Helper()
		col, err := env.app.FindCollectionByNameOrId(collection)
		if err != nil {
			t.Fatal(err)
		}
		r := core.NewRecord(col)
		r.Load(data)
		if err := env.app.SaveNoValidate(r); err != nil {
			t.Fatal(err)
		}
	}

	const other = "a2otherorg00000"
	save(core.CollectionNameOrgs, map[string]any{"id": other, "name": "Attacker Org", "slug": "attacker-org"})
	save(core.CollectionNameOrgMembers, map[string]any{"org": other, "user": u.Id, "role": "member", "status": "active"})
	save(core.CollectionNameOrgMembers, map[string]any{"org": covOrg, "user": u.Id, "role": "viewer", "status": "active"})
	save(core.CollectionNameRecoveryCodes, map[string]any{"org": other, "user": u.Id})

	if _, err := env.login("squat@" + covDomain); err != nil {
		t.Fatal(err)
	}

	count := func(table string, where dbx.HashExp) int64 {
		t.Helper()
		n, err := env.app.CountRecords(table, where)
		if err != nil {
			t.Fatal(err)
		}

		return n
	}

	if n := count(core.CollectionNameOrgMembers, dbx.HashExp{"user": u.Id, "org": other}); n != 0 {
		t.Error("the membership of the other org survived the takeover")
	}
	if n := count(core.CollectionNameOrgMembers, dbx.HashExp{"user": u.Id, "org": covOrg, "role": "viewer"}); n != 1 {
		t.Error("the membership of the connection's org must stay as it was")
	}
	if n := count(core.CollectionNameRecoveryCodes, dbx.HashExp{"user": u.Id}); n != 0 {
		t.Error("a recovery code from before the takeover is still there")
	}
}
