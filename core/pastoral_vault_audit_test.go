package core_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func (w *vaultWorld) directRow(extra map[string]any) *core.Record {
	w.t.Helper()

	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(w.t, err)

	r := core.NewRecord(keys)
	r.Set("org", w.org.Id)
	r.Set("user", w.author.Id)
	r.Set("recoveryWrap", vaultWrap())

	for k, v := range extra {
		r.Set(k, v)
	}

	vaultMust(w.t, w.app.Save(r))

	return r
}

func TestDirectVaultKeyWritesAreAudited(t *testing.T) {
	w := newVaultWorld(t)
	row := w.directRow(nil)

	created := w.audit(core.AuditActionVaultDirectCreate)
	if len(created) != 1 || created[0].GetString("targetId") != row.Id || created[0].GetString("targetCollection") != core.CollectionNamePastoralVaultKeys {
		t.Fatalf("create entries: %d", len(created))
	}

	meta := toJSON(t, created[0].Get("meta"))
	if !strings.Contains(meta, w.org.Id) || !strings.Contains(meta, row.Id) || strings.Contains(meta, "changed") {
		t.Fatalf("create meta: %s", meta)
	}

	old := row.GetString("recoveryWrap")

	// as the records API does: load the row afresh, then change it
	row = core.FindVaultKey(w.app, w.org.Id, w.author.Id)
	row.Set("prfWrap", vaultWrap())
	row.Set("prfCredentialId", vaultRand(32))
	vaultMust(t, w.app.Save(row))

	updated := w.audit(core.AuditActionVaultDirectUpdate)
	if len(updated) != 1 {
		t.Fatalf("update entries: %d", len(updated))
	}

	var um struct{ Changed []string }

	vaultMust(t, json.Unmarshal([]byte(toJSON(t, updated[0].Get("meta"))), &um))

	changed := um.Changed
	if len(changed) != 2 || !slices.Contains(changed, "prfWrap") || !slices.Contains(changed, "prfCredentialId") {
		t.Fatalf("only the slots that changed are named: %v", changed)
	}

	vaultMust(t, w.app.Delete(row))

	deleted := w.audit(core.AuditActionVaultDirectDelete)
	if len(deleted) != 1 || deleted[0].GetString("targetId") != row.Id {
		t.Fatalf("delete entries: %d", len(deleted))
	}

	// no slot and no user id in any entry, and none in the generic record log
	for _, e := range slices.Concat(created, updated, deleted) {
		all := toJSON(t, e.FieldsData())
		if strings.Contains(all, old) || strings.Contains(all, row.GetString("prfWrap")) || strings.Contains(all, w.author.Id) {
			t.Fatalf("entry leaks: %s", all)
		}
	}

	rows, err := w.app.FindRecordsByFilter(core.CollectionNameAuditLog, "targetCollection={:c} && action!~'pastoral_vault'", "", 0, 0,
		map[string]any{"c": core.CollectionNamePastoralVaultKeys})
	vaultMust(t, err)

	if len(rows) != 0 {
		t.Fatalf("the generic record log must not copy key rows: %d", len(rows))
	}
}

func TestDirectVaultKeyWriteInsideATransactionSharesItsFate(t *testing.T) {
	w := newVaultWorld(t)
	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)

	// committed together
	err = w.app.RunInTransaction(func(tx core.App) error {
		r := core.NewRecord(keys)
		r.Set("org", w.org.Id)
		r.Set("user", w.author.Id)
		r.Set("recoveryWrap", vaultWrap())

		return tx.Save(r)
	})
	vaultMust(t, err)

	if n := len(w.audit(core.AuditActionVaultDirectCreate)); n != 1 {
		t.Fatalf("a committed write has its entry: %d", n)
	}

	// rolled back together: neither the change nor the entry survive
	boom := errors.New("boom")

	err = w.app.RunInTransaction(func(tx core.App) error {
		r := core.NewRecord(keys)
		r.Set("org", w.org.Id)
		r.Set("user", w.holder.Id)
		r.Set("recoveryWrap", vaultWrap())

		if err := tx.Save(r); err != nil {
			return err
		}

		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("rollback error: %v", err)
	}

	if core.FindVaultKey(w.app, w.org.Id, w.holder.Id) != nil || len(w.audit(core.AuditActionVaultDirectCreate)) != 1 {
		t.Fatal("a rolled-back write must leave no row and no entry")
	}
}

func TestDirectVaultKeyWriteRecordsTheActor(t *testing.T) {
	w := newVaultWorld(t)

	ctx := core.WithAuditContext(t.Context(), core.NewAuditActorFromRecord(w.holder), "203.0.113.9")
	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)

	r := core.NewRecord(keys)
	r.Set("org", w.org.Id)
	r.Set("user", w.author.Id)
	r.Set("recoveryWrap", vaultWrap())
	vaultMust(t, w.app.WithContext(ctx).Save(r))

	e := w.audit(core.AuditActionVaultDirectCreate)
	if len(e) != 1 || e[0].GetString("actorId") != w.holder.Id || e[0].GetString("ip") != "203.0.113.9" {
		t.Fatalf("the entry names who made the change: %v", e)
	}

	// without a context the entry is the system's
	w.directRow(map[string]any{"user": w.holder.Id})

	e = w.audit(core.AuditActionVaultDirectCreate)

	system := 0
	for _, r := range e {
		if r.GetString("actorType") == core.AuditActorTypeSystem {
			system++
		}
	}

	if len(e) != 2 || system != 1 {
		t.Fatalf("one system entry beside the first: %v", e)
	}
}

func TestVaultSaveWritesItsOwnEntriesOnly(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()

	e := w.audit(core.AuditActionVaultEnroll)
	if len(e) != 1 || e[0].GetString("targetId") != row.Id || e[0].GetString("targetCollection") != core.CollectionNamePastoralVaultKeys {
		t.Fatalf("enroll entry: %v", e)
	}

	if !strings.Contains(toJSON(t, e[0].Get("meta")), `"prfSlot":false`) {
		t.Fatal("the entry says whether a PRF slot exists")
	}

	// a PRF slot is reported as present, never as a value
	_, _, err := w.save(core.VaultKeyInput{PRFWrap: vaultWrap(), PRFCredentialId: vaultRand(32), Expect: core.VaultKeyVersion(row)})
	vaultMust(t, err)

	r := w.audit(core.AuditActionVaultReplace)
	if len(r) != 1 || !strings.Contains(toJSON(t, r[0].Get("meta")), `"prfSlot":true`) {
		t.Fatalf("replace entry: %v", r)
	}
}
