package core

import (
	"fmt"
	"slices"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (Claviger #86, 86-6 stage 2): the hooks of the author vault.
//
//   - the org setting pastoralVault must be a boolean;
//   - a vault note (field vault = true) can only be created by an author who
//     enrolled a vault in an org that opted in, only as a private or sealed
//     note, only with a ciphertext envelope naming the author's key row, and
//     it is always sealed. The vault flag, and the visibility, never change
//     afterwards (a note that leaves the vault is re-encrypted by its author
//     in the browser and written as a new, ordinary note);
//   - break-glass is refused for a vault note: the server cannot decrypt it,
//     so a grant would open nothing and only pretend to protect it.

const vaultBreakGlassRefusal = "Break-glass access is disabled for vault notes: the note is encrypted in its author's browser and the server cannot decrypt it. Only the author can read it."

func vaultFieldErr(field, code, msg string) error {
	return validation.Errors{field: validation.NewError(code, msg)}
}

func (app *BaseApp) registerPastoralVaultHooks() {
	app.registerPastoralVaultAuditHooks()

	app.OnRecordValidate(CollectionNameOrgs).Bind(&hook.Handler[*RecordEvent]{
		Id: "__clvPastoralVaultSetting__",
		Func: func(e *RecordEvent) error {
			if v, ok := orgSettings(e.Record)[PastoralVaultSetting]; ok {
				if _, isBool := v.(bool); !isBool {
					return vaultFieldErr("settings", "validation_pastoral_vault", PastoralVaultSetting+" must be true or false.")
				}
			}

			return e.Next()
		},
	})

	app.OnRecordValidate().Bind(&hook.Handler[*RecordEvent]{
		Id:       "__clvPastoralVaultNote__",
		Priority: -10,
		Func:     validateVaultNote,
	})

	app.OnRecordCreate(CollectionNameBreakGlass).Bind(&hook.Handler[*RecordEvent]{
		Id: "__clvPastoralVaultBreakGlass__",
		Func: func(e *RecordEvent) error {
			_, note, _, err := loadPastoralNote(e.App, e.Record.GetString("collection"), e.Record.GetString("recordId"))
			if err == nil && IsVaultNote(note) {
				return orgErr(409, vaultBreakGlassRefusal)
			}

			return e.Next()
		},
	})
}

func validateVaultNote(e *RecordEvent) error {
	rec := e.Record

	if !IsPastoralCollection(rec.Collection()) || rec.Collection().Fields.GetByName("vault") == nil {
		return e.Next()
	}

	orig := rec.Original()
	existing := !rec.IsNew() && orig != nil
	vault := rec.GetBool("vault")

	if existing && orig.GetBool("vault") != vault {
		return vaultFieldErr("vault", "validation_vault_immutable", "A note cannot move into or out of the vault. Write a new note instead.")
	}

	if !vault {
		return e.Next()
	}

	if err := checkVaultNoteShape(e.App, rec, orig, existing); err != nil {
		return err
	}

	// a vault note is always author-only, whatever the visibility says
	rec.Set("sealed", true)

	return e.Next()
}

func checkVaultNoteShape(app App, rec, orig *Record, existing bool) error {
	if existing {
		if rec.GetString("visibility") != orig.GetString("visibility") {
			return vaultFieldErr("visibility", "validation_vault_visibility",
				"A vault note keeps its visibility. To widen it, write a new ordinary note.")
		}
	} else if err := checkNewVaultNote(app, rec); err != nil {
		return err
	}

	// An update that leaves the body alone (unlinking the subject, a moderator
	// archive) must still work after the author's key row is gone: erasure
	// deletes it, and the ciphertext it sealed is then permanent. The envelope is
	// bound to the author and org, so the skip holds only while those are
	// unchanged too.
	if existing &&
		rec.GetString("body") == orig.GetString("body") &&
		rec.GetString("author") == orig.GetString("author") &&
		rec.GetString("org") == orig.GetString("org") {
		return nil
	}

	return checkVaultBody(app, rec)
}

func checkNewVaultNote(app App, rec *Record) error {
	if rec.GetString("visibility") != PastoralVisibilityPrivate && !rec.GetBool("sealed") {
		return vaultFieldErr("vault", "validation_vault_level", "Only private and sealed notes can be vault notes.")
	}

	org, err := app.FindRecordById(CollectionNameOrgs, rec.GetString("org"))
	if err != nil || !PastoralVaultEnabled(org) {
		return vaultFieldErr("vault", "validation_vault_disabled", "The author vault is not enabled for this org.")
	}

	return nil
}

// checkVaultBody refuses a vault note whose body is not a ciphertext envelope
// made for this author's key row in this org.
func checkVaultBody(app App, rec *Record) error {
	env, err := ParseVaultEnvelope(rec.GetString("body"))
	if err != nil {
		return vaultFieldErr("body", "validation_vault_body", err.Error())
	}

	row := FindVaultKey(app, rec.GetString("org"), rec.GetString("author"))
	if row == nil {
		return vaultFieldErr("body", "validation_vault_no_key", "The author has not set up a vault in this org yet.")
	}

	if row.Id != env.KeyId {
		return vaultFieldErr("body", "validation_vault_key", fmt.Sprintf("The envelope names key %q, which is not the author's vault key in this org.", env.KeyId))
	}

	return nil
}

// sealedReadMeta is the meta of the "read" audit entry of sealed notes. For a
// vault note the entry says the ciphertext was fetched: the server cannot know
// that anyone decrypted it (spike 86-6, "Break-glass when the server cannot
// decrypt"), so the entry never claims more than "fetched".
func sealedReadMeta(collection string, recs []*Record, ids, orgIds, grantIds []string, superuser bool) map[string]any {
	meta := map[string]any{
		"collection": collection,
		"recordIds":  ids,
		"orgIds":     orgIds,
		"grantIds":   nonNilStrings(grantIds),
		"grantId":    "",
	}

	if len(orgIds) > 0 {
		meta["orgId"] = orgIds[0]
	}

	if len(grantIds) > 0 {
		meta["grantId"] = grantIds[0]
	}

	if superuser {
		meta["superuser"] = true
	}

	for _, r := range recs {
		if IsVaultNote(r) && slices.Contains(ids, r.Id) {
			meta["vault"], meta["fetched"] = true, true

			break
		}
	}

	return meta
}
