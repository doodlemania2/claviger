package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
)

// Fork-local (Claviger #86, 86-6 stage 2): the wrapped vault keys.
//
// One row per person and org in _pastoralVaultKeys holds the person's vault
// key sealed twice, each time under a key only the person can make:
//
//   - recoveryWrap, under a key derived from the printed recovery key. Always
//     present: lose both unlock methods and the notes are gone.
//   - prfWrap, under a key derived from the WebAuthn PRF output of one passkey
//     (prfCredentialId). Optional: not every browser or authenticator has PRF.
//
// The rows are written by the author's own request only (SaveVaultKey), and
// staff-vouched recovery never touches them: recovery removes the passkeys,
// so the PRF slot goes dead, the recovery slot still opens the vault, and the
// person replaces the PRF slot from the vault page.

// VaultKeyInput is what an author sends to enroll or replace their slots.
type VaultKeyInput struct {
	Org             string
	RecoveryWrap    string
	PRFWrap         string
	PRFCredentialId string
	// Expect is the Version of the row the caller last saw; empty means an
	// enroll, which fails when a row exists.
	Expect string
}

// VaultStatus is what the vault page needs to unlock: the wrapped keys of the
// caller (never anybody else's), and where the notes live.
type VaultStatus struct {
	Org                  string
	Enabled              bool
	Enrolled             bool
	KeyId                string
	Collection           string
	CollectionId         string
	RecoveryWrap         string
	PRFWrap              string
	PRFCredentialId      string
	PRFCredentialPresent bool
	Version              string
	// CredentialIds are the caller's own passkeys' credential ids, so the page
	// can ask only those for the PRF output (a passkey of another account
	// would open nothing and confuse the setup).
	CredentialIds []string
}

// FindVaultKey returns the vault key row of the person in the org, or nil.
func FindVaultKey(app App, orgId, userId string) *Record {
	if _, err := app.FindCachedCollectionByNameOrId(CollectionNamePastoralVaultKeys); err != nil {
		return nil
	}

	rec, err := app.FindFirstRecordByFilter(CollectionNamePastoralVaultKeys, "org={:org} && user={:user}",
		dbx.Params{"org": orgId, "user": userId})
	if err != nil {
		return nil
	}

	return rec
}

func vaultOrgFor(app App, auth *Record, ref string) (*Record, error) {
	if auth == nil || auth.IsSuperuser() {
		return nil, orgErr(403, "Only a member of the org has a vault.")
	}

	org, err := FindOrg(app, ref)
	if err != nil || ActiveOrgMember(app, org, auth.Id) == nil {
		return nil, orgErr(404, "Org not found.")
	}

	return org, nil
}

// PastoralVaultStatus returns the vault state of the caller in the org. It is
// a 404 when the org has not opted in and the caller has no vault: the
// feature does not exist for that org.
func PastoralVaultStatus(app App, auth *Record, orgRef string) (*VaultStatus, error) {
	org, err := vaultOrgFor(app, auth, orgRef)
	if err != nil {
		return nil, err
	}

	row := FindVaultKey(app, org.Id, auth.Id)
	if !PastoralVaultEnabled(org) && row == nil {
		return nil, orgErr(404, "The author vault is not enabled for this org.")
	}

	st := &VaultStatus{Org: org.Id, Enabled: PastoralVaultEnabled(org)}
	st.Collection, st.CollectionId = vaultNotesCollection(app)

	st.CredentialIds = ownCredentialIds(app, auth.Id)

	if row == nil {
		return st, nil
	}

	st.Enrolled = true
	st.KeyId = row.Id
	st.RecoveryWrap = row.GetString("recoveryWrap")
	st.PRFWrap = row.GetString("prfWrap")
	st.PRFCredentialId = row.GetString("prfCredentialId")
	st.Version = VaultKeyVersion(row)

	if st.PRFCredentialId != "" {
		_, err := app.FindFirstRecordByFilter(CollectionNameWebAuthnCredentials, "recordRef={:u} && credentialId={:c}",
			dbx.Params{"u": auth.Id, "c": st.PRFCredentialId})
		st.PRFCredentialPresent = err == nil
	}

	return st, nil
}

// ownCredentialIds returns the credential ids (base64url) of the person's passkeys.
func ownCredentialIds(app App, userId string) []string {
	ids := []string{}

	rows, err := app.FindAllRecords(CollectionNameWebAuthnCredentials, dbx.HashExp{"recordRef": userId})
	if err != nil {
		return ids
	}

	for _, r := range rows {
		if id := r.GetString("credentialId"); id != "" {
			ids = append(ids, id)
		}
	}

	return ids
}

// vaultNotesCollection names the pastoral collection that can hold vault
// notes (it has the vault field).
func vaultNotesCollection(app App) (name, id string) {
	cols, err := app.FindAllCollections(CollectionTypeBase)
	if err != nil {
		return "", ""
	}

	for _, c := range cols {
		if IsPastoralCollection(c) && c.Fields.GetByName("vault") != nil {
			return c.Name, c.Id
		}
	}

	return "", ""
}

func validateVaultKeyInput(in VaultKeyInput) error {
	if err := ValidateVaultWrap(in.RecoveryWrap); err != nil {
		return orgErr(400, "recoveryWrap: "+err.Error())
	}

	if (in.PRFWrap == "") != (in.PRFCredentialId == "") {
		return orgErr(400, "prfWrap and prfCredentialId go together.")
	}

	if in.PRFWrap == "" {
		return nil
	}

	if err := ValidateVaultWrap(in.PRFWrap); err != nil {
		return orgErr(400, "prfWrap: "+err.Error())
	}

	if err := ValidateVaultCredentialId(in.PRFCredentialId); err != nil {
		return orgErr(400, "prfCredentialId: "+err.Error())
	}

	return nil
}

// SaveVaultKey stores the caller's own wrapped keys (enroll the first time,
// replace afterwards) and writes an audit entry. Nobody can write another
// person's row through it. The route also needs a fresh passkey. The
// recovery slot is required; the note envelopes name the row by its id, which
// never changes, so replacing the slots keeps every note readable as long as
// the new slots wrap the same vault key (the page unlocks it first).
func SaveVaultKey(app App, ctx context.Context, auth *Record, in VaultKeyInput) (*Record, bool, error) {
	org, err := vaultOrgFor(app, auth, in.Org)
	if err != nil {
		return nil, false, err
	}

	if !PastoralVaultEnabled(org) {
		return nil, false, orgErr(404, "The author vault is not enabled for this org.")
	}

	if err := validateVaultKeyInput(in); err != nil {
		return nil, false, err
	}

	col, err := app.FindCachedCollectionByNameOrId(CollectionNamePastoralVaultKeys)
	if err != nil {
		return nil, false, orgErr(404, "The author vault is not available.")
	}

	var (
		row     *Record
		created bool
	)

	// The read, the compare and the write share one transaction, so two tabs
	// cannot both pass the check; the unique (org, user) index backs it up.
	ctx = vaultSaveContext(ctx)

	err = app.RunInTransaction(func(txApp App) error {
		txApp = txApp.WithContext(ctx)
		row = FindVaultKey(txApp, org.Id, auth.Id)
		created = row == nil

		if err := checkVaultExpect(row, in.Expect); err != nil {
			return err
		}

		if created {
			row = NewRecord(col)
			row.Set("org", org.Id)
			row.Set("user", auth.Id)
		} else if err := claimVaultRow(txApp, row); err != nil {
			return err
		}

		if err := writeVaultSlots(txApp, row, in, created); err != nil {
			return err
		}

		return writeVaultAudit(txApp, ctx, row, created)
	})
	if err != nil {
		return nil, false, err
	}

	return row, created, nil
}

// writeVaultSlots sets the three slots and saves the row.
func writeVaultSlots(txApp App, row *Record, in VaultKeyInput, created bool) error {
	row.Set("recoveryWrap", in.RecoveryWrap)
	row.Set("prfWrap", in.PRFWrap)
	row.Set("prfCredentialId", in.PRFCredentialId)

	if err := txApp.Save(row); err != nil {
		if created && isVaultKeyUniqueErr(err) {
			// lost the enroll race: the other writer's row committed first
			// (PostgreSQL READ COMMITTED lets both pass the read above)
			return errVaultAlreadyEnrolled()
		}

		return wrapOrgSaveErr(err)
	}

	return nil
}

// VaultKeyVersion names the current content of a key row (a hash of its three
// slots, never the slots themselves). A replace must carry the version it was
// made against.
func VaultKeyVersion(row *Record) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		row.Id, row.GetString("recoveryWrap"), row.GetString("prfWrap"), row.GetString("prfCredentialId"),
	}, "\x00")))

	return hex.EncodeToString(sum[:])
}

func errVaultAlreadyEnrolled() error {
	return orgErr(409, "A vault is already set up for you in this org. Reload the page and unlock it.")
}

// isVaultKeyUniqueErr reports a violation of the unique (org, user) index. The
// record save normalizes every dialect's unique error into per-field
// validation errors (core/validators), so it is recognized by the code on the
// index's own columns.
func isVaultKeyUniqueErr(err error) bool {
	var errs validation.Errors
	if !errors.As(err, &errs) {
		return false
	}

	for _, name := range []string{"org", "user"} {
		var ve validation.Error
		if e, ok := errs[name]; ok && errors.As(e, &ve) && ve.Code() == "validation_not_unique" {
			return true
		}
	}

	return false
}

// checkVaultExpect makes the write a compare-and-swap. An enroll (expect
// empty) needs that no row exists; a replace needs the row to still have the
// version the caller saw. Anything else is a 409, and nothing is written: a
// second enroll would otherwise replace the vault key and strand every note
// sealed under the first.
func checkVaultExpect(row *Record, expect string) error {
	switch {
	case row == nil && expect == "":
		return nil
	case row != nil && expect == "":
		return errVaultAlreadyEnrolled()
	case row == nil:
		return orgErr(409, "The vault changed since this page loaded. Reload the page.")
	case subtle.ConstantTimeCompare([]byte(VaultKeyVersion(row)), []byte(expect)) != 1:
		return orgErr(409, "The vault changed since this page loaded (another tab or device). Reload the page and try again.")
	}

	return nil
}

func writeVaultAudit(app App, ctx context.Context, row *Record, created bool) error {
	if !auditAvailable(app) {
		return nil
	}

	action := AuditActionVaultReplace
	if created {
		action = AuditActionVaultEnroll
	}

	entry := &AuditEntry{
		Action:         action,
		CollectionId:   row.Collection().Id,
		CollectionName: CollectionNamePastoralVaultKeys,
		RecordId:       row.Id,
		// no key material in the log: ids and which slots exist
		Meta: map[string]any{
			"orgId": row.GetString("org"), "keyId": row.Id, "prfSlot": row.GetString("prfWrap") != "",
		},
	}

	applyAuditContext(ctx, entry)

	return WriteAuditEntry(app, ctx, entry, nil)
}

// claimVaultRow takes the row lock with an UPDATE that matches only the slots
// read above. Under PostgreSQL READ COMMITTED a concurrent replace that
// committed in between makes the WHERE fail on re-check (0 rows), so the
// second writer gets a 409 instead of overwriting; on SQLite the transaction
// already serializes writers and the UPDATE matches 1 row.
//
// The UPDATE must really change the row: MySQL (no CLIENT_FOUND_ROWS here)
// reports 0 affected rows for an UPDATE that sets a column to its current
// value, which would 409 every replace. recoveryWrap is a required slot that
// is never empty, so blanking it always changes the row on every dialect; the
// Save that follows in the same transaction writes the new wrap, and a failure
// rolls the blank back.
func claimVaultRow(txApp App, row *Record) error {
	res, err := txApp.NonconcurrentDB().Update(row.Collection().Name,
		dbx.Params{"recoveryWrap": ""},
		dbx.HashExp{
			"id":              row.Id,
			"recoveryWrap":    row.GetString("recoveryWrap"),
			"prfWrap":         row.GetString("prfWrap"),
			"prfCredentialId": row.GetString("prfCredentialId"),
		}).Execute()
	if err != nil {
		return err
	}

	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return orgErr(409, "The vault changed since this page loaded. Reload the page.")
	}

	return nil
}
