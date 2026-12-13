package migrations_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

func scimCreatedMigration(t *testing.T) *core.Migration {
	t.Helper()

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1780090100_add_org_member_scim_created.go" {
			return m
		}
	}

	t.Fatal("migration 1780090100 is not registered")

	return nil
}

// Security review 6: the down step must be able to drop the system field, and
// the backfill must not guess that an account is SCIM-created.
func TestScimCreatedMigrationDownAndConservativeBackfill(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	mig := scimCreatedMigration(t)

	members, err := app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	if err != nil {
		t.Fatal(err)
	}

	if members.Fields.GetByName("scimCreated") == nil {
		t.Fatal("the test app should carry the migrated field")
	}

	// down: used to fail with "System fields cannot be deleted or renamed"
	if err := app.RunInTransaction(mig.Down); err != nil {
		t.Fatalf("down: %v", err)
	}

	members, _ = app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	if members.Fields.GetByName("scimCreated") != nil {
		t.Fatal("down left the field behind")
	}

	// a SCIM membership saved in the same moment as its user (what the old
	// heuristic took as proof of SCIM creation)
	orgs, _ := app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	org := core.NewRecord(orgs)
	org.Set("name", "Org")
	org.Set("slug", "org")

	if err := app.Save(org); err != nil {
		t.Fatal(err)
	}

	users, _ := app.FindCollectionByNameOrId("users")
	user := core.NewRecord(users)
	user.SetEmail("scim@x.test")
	user.SetPassword("password123")

	if err := app.Save(user); err != nil {
		t.Fatal(err)
	}

	m := core.NewRecord(members)
	m.Set("org", org.Id)
	m.Set("user", user.Id)
	m.Set("role", core.OrgRoleMember)
	m.Set("status", core.OrgStatusActive)
	m.Set("source", core.OrgSourceSCIM)

	if err := app.Save(m); err != nil {
		t.Fatal(err)
	}

	// up again: the backfill marks nothing as SCIM-created
	if err := app.RunInTransaction(mig.Up); err != nil {
		t.Fatalf("up: %v", err)
	}

	got, err := app.FindRecordById(core.CollectionNameOrgMembers, m.Id)
	if err != nil {
		t.Fatal(err)
	}

	if got.Collection().Fields.GetByName("scimCreated") == nil {
		t.Fatal("up did not add the field")
	}

	if got.GetBool("scimCreated") {
		t.Fatal("the backfill guessed that an old SCIM membership is SCIM-created")
	}
}
