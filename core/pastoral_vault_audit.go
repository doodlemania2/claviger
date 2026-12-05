package core

import (
	"context"

	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (Claviger #86, 86-6 stage 2, review finding S6): the audit of
// direct writes to _pastoralVaultKeys.
//
// The collection is excluded from the generic record log (its before and after
// values are wrapped keys), and SaveVaultKey writes its own explicit entries.
// A superuser can still create, change or delete a row through the records
// API, and erasure and an org delete remove rows too. Those writes are the
// ones with no trace, so every create, update and delete that does not come
// through SaveVaultKey writes one entry here. The entry holds ids, the action
// and the NAMES of the slots that changed, never a slot. Erasure and the org
// cascade are recorded as well, deliberately: losing a vault is exactly what
// someone reviewing the log needs to see. The user id is left out, so an erased
// person is not named by the entry that records their erasure.
//
// The write is audited, not refused, so erasure and cascades keep working.

const (
	AuditActionVaultDirectCreate = "pastoral_vault_direct_create"
	AuditActionVaultDirectUpdate = "pastoral_vault_direct_update"
	AuditActionVaultDirectDelete = "pastoral_vault_direct_delete"
)

// vaultViaSaveCtxKey marks a write made by SaveVaultKey, which writes its own entry.
type vaultViaSaveCtxKey struct{}

func vaultSaveContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, vaultViaSaveCtxKey{}, true)
}

func (app *BaseApp) registerPastoralVaultAuditHooks() {
	for _, b := range []struct {
		hook   *hook.TaggedHook[*RecordEvent]
		id     string
		action string
	}{
		{app.OnRecordCreateExecute(CollectionNamePastoralVaultKeys), "__clvVaultKeysAuditCreate__", AuditActionVaultDirectCreate},
		{app.OnRecordUpdateExecute(CollectionNamePastoralVaultKeys), "__clvVaultKeysAuditUpdate__", AuditActionVaultDirectUpdate},
		{app.OnRecordDeleteExecute(CollectionNamePastoralVaultKeys), "__clvVaultKeysAuditDelete__", AuditActionVaultDirectDelete},
	} {
		action := b.action

		b.hook.Bind(&hook.Handler[*RecordEvent]{
			Id:       b.id,
			Priority: 100,
			Func:     func(e *RecordEvent) error { return auditVaultDirectWrite(e, action) },
		})
	}
}

func auditVaultDirectWrite(e *RecordEvent, action string) error {
	if ctx := e.App.Context(); ctx != nil && ctx.Value(vaultViaSaveCtxKey{}) != nil {
		return e.Next()
	}

	if !auditAvailable(e.App) {
		return e.Next()
	}

	// the change and its entry are one transaction
	if e.App.IsTransactional() {
		return auditVaultNextAndWrite(e, action)
	}

	originalApp := e.App
	err := e.App.RunInTransaction(func(txApp App) error {
		e.App = txApp

		return auditVaultNextAndWrite(e, action)
	})
	e.App = originalApp

	return err
}

func auditVaultNextAndWrite(e *RecordEvent, action string) error {
	if err := e.Next(); err != nil {
		return err
	}

	meta := map[string]any{"orgId": e.Record.GetString("org"), "keyId": e.Record.Id}

	if action == AuditActionVaultDirectUpdate {
		meta["changed"] = vaultChangedSlots(e.Record)
	}

	entry := &AuditEntry{
		Action:         action,
		CollectionId:   e.Record.Collection().Id,
		CollectionName: CollectionNamePastoralVaultKeys,
		RecordId:       e.Record.Id,
		Meta:           meta,
	}

	ctx := e.App.Context()
	applyAuditContext(ctx, entry)

	return WriteAuditEntry(e.App, ctx, entry, nil)
}

// vaultChangedSlots names the slot fields whose value changed, never the values.
func vaultChangedSlots(rec *Record) []string {
	changed := []string{}
	orig := rec.Original()

	for _, f := range []string{"recoveryWrap", "prfWrap", "prfCredentialId"} {
		if orig == nil || rec.GetString(f) != orig.GetString(f) {
			changed = append(changed, f)
		}
	}

	return changed
}
