package core_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func TestPastoralVaultKeysCollectionShape(t *testing.T) {
	w := newVaultWorld(t)

	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)

	if !keys.System || keys.ListRule != nil || keys.ViewRule != nil || keys.CreateRule != nil || keys.UpdateRule != nil || keys.DeleteRule != nil {
		t.Fatal("a system collection that only superusers see; the vault routes do the rest")
	}

	for _, f := range []string{"org", "user", "recoveryWrap"} {
		if fld := keys.Fields.GetByName(f); fld == nil || !fld.GetSystem() {
			t.Fatalf("system field %s", f)
		}
	}

	if _, ok := keys.Fields.GetByName("org").(*core.RelationField); !ok || !keys.Fields.GetByName("org").(*core.RelationField).CascadeDelete {
		t.Fatal("deleting the org deletes its vault rows")
	}

	if idx := keys.GetIndex("idx_pastoralVaultKeys_person"); !strings.Contains(strings.ToUpper(idx), "UNIQUE") || !strings.Contains(idx, "org") || !strings.Contains(idx, "user") {
		t.Fatalf("one row per person and org: %q", idx)
	}

	if core.PastoralVaultKeysDataMap.Treatment != core.DataMapTreatmentErase || core.PastoralVaultKeysDataMap.Collection != keys.Name {
		t.Fatalf("data map: %+v", core.PastoralVaultKeysDataMap)
	}
}

func TestEnsurePastoralVaultKeysIsIdempotent(t *testing.T) {
	w := newVaultWorld(t)

	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)

	if err := core.EnsurePastoralVaultKeys(w.app); err != nil {
		t.Fatal(err)
	}

	again, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)
	if again.Id != keys.Id {
		t.Fatal("an existing collection is left alone")
	}
}

func TestEnsurePastoralVaultKeysCreatesAMissingCollection(t *testing.T) {
	w := newVaultWorld(t)

	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)
	// system collections are protected from deletion by the model hooks; the
	// migration that made it also owns its removal, so drop the table the same way
	if _, err := w.app.DB().NewQuery("DROP TABLE {{" + keys.Name + "}}").Execute(); err != nil {
		t.Fatal(err)
	}

	if _, err := w.app.DB().NewQuery("DELETE FROM _collections WHERE id={:id}").Bind(map[string]any{"id": keys.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	vaultMust(t, w.app.ReloadCachedCollections())

	if _, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys); err == nil {
		t.Fatal("setup: the collection must be gone")
	}

	vaultMust(t, core.EnsurePastoralVaultKeys(w.app))

	if _, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys); err != nil {
		t.Fatalf("the collection must be created: %v", err)
	}
}

func TestUpgradePastoralVaultAddsTheFieldOnce(t *testing.T) {
	w := newVaultWorld(t)

	w.notes.Fields.RemoveByName("vault")
	vaultMust(t, w.app.Save(w.notes))

	changed, err := core.UpgradePastoralVault(w.app)
	if err != nil || len(changed) != 1 || changed[0] != w.notes.Name {
		t.Fatalf("upgrade: %v %v", changed, err)
	}

	col, _ := w.app.FindCollectionByNameOrId(w.notes.Name)
	if f, ok := col.Fields.GetByName("vault").(*core.BoolField); !ok || f == nil {
		t.Fatal("the vault field is a bool")
	}

	if changed, err = core.UpgradePastoralVault(w.app); err != nil || len(changed) != 0 {
		t.Fatalf("idempotent: %v %v", changed, err)
	}
}
