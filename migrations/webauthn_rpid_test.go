package migrations_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

func webauthnRPIdMigration(t *testing.T) *core.Migration {
	t.Helper()

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1780090500_add_webauthn_rpid.go" {
			return m
		}
	}

	t.Fatal("migration 1780090500 is not registered")

	return nil
}

func TestWebAuthnRPIdMigrationAddsFieldAndLeavesRowsUntouched(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	mig := webauthnRPIdMigration(t)

	col, err := app.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := col.Fields.GetByName("rpId").(*core.TextField)
	if !ok || f == nil {
		t.Fatal("the credentials collection should carry a text field rpId")
	}
	if f.Required || !f.Hidden {
		t.Fatalf("rpId must be optional and hidden: required=%v hidden=%v", f.Required, f.Hidden)
	}

	// down, then a legacy row written without the field, then up again
	if err := app.RunInTransaction(mig.Down); err != nil {
		t.Fatalf("down: %v", err)
	}
	col, _ = app.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
	if col.Fields.GetByName("rpId") != nil {
		t.Fatal("down left the field behind")
	}

	legacy := core.NewRecord(col)
	legacy.Set("collectionRef", "_pb_users_auth_")
	legacy.Set("recordRef", "4q1xlclmfloku33")
	legacy.Set("credentialId", "legacy-cred")
	legacy.Set("publicKey", "AAAA")
	if err := app.SaveNoValidate(legacy); err != nil {
		t.Fatal(err)
	}

	if err := app.RunInTransaction(mig.Up); err != nil {
		t.Fatalf("up: %v", err)
	}
	// idempotent
	if err := app.RunInTransaction(mig.Up); err != nil {
		t.Fatalf("second up: %v", err)
	}

	row, err := app.FindRecordById(core.CollectionNameWebAuthnCredentials, legacy.Id)
	if err != nil {
		t.Fatal(err)
	}
	if got := row.GetString("rpId"); got != "" {
		t.Fatalf("an existing row must keep an empty rpId, got %q", got)
	}
	if got := row.GetString("credentialId"); got != "legacy-cred" {
		t.Fatalf("existing row changed: %q", got)
	}
}
