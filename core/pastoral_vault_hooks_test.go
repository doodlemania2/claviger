package core_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"

	"github.com/doodlemania2/claviger/core"
)

// wantFieldErr expects a validation error keyed on exactly this field, with
// exactly this code; why labels the case.
func wantFieldErr(t *testing.T, err error, field, code, why string) {
	t.Helper()

	if err == nil {
		t.Fatalf("%s: expected an error on %s", why, field)
	}

	var ve validation.Errors
	if !errors.As(err, &ve) {
		t.Fatalf("%s: expected validation errors, got %T: %v", why, err, err)
	}

	fe, ok := ve[field]
	if !ok {
		t.Fatalf("%s: the error must be keyed on %s: %v", why, field, err)
	}

	coded, ok := fe.(validation.Error)
	if !ok || coded.Code() != code {
		t.Fatalf("%s: want code %s on %s, got %v", why, code, field, fe)
	}
}

func TestVaultSettingMustBeABoolean(t *testing.T) {
	w := newVaultWorld(t)

	for _, bad := range []any{"yes", 1, "true", []any{true}} {
		org, _ := w.app.FindRecordById(core.CollectionNameOrgs, w.org.Id)
		org.Set("settings", map[string]any{core.PastoralVaultSetting: bad})

		if err := w.app.Save(org); err == nil || !strings.Contains(err.Error(), "settings") {
			t.Fatalf("%v must be refused: %v", bad, err)
		}
	}

	for _, ok := range []any{true, false} {
		w.setVault(ok)

		if core.PastoralVaultEnabled(w.org) != ok {
			t.Fatalf("opt-in %v", ok)
		}
	}

	// the key can be absent, and a missing org is simply off
	org, _ := w.app.FindRecordById(core.CollectionNameOrgs, w.org.Id)
	org.Set("settings", map[string]any{})
	vaultMust(t, w.app.Save(org))

	if core.PastoralVaultEnabled(org) || core.PastoralVaultEnabled(nil) {
		t.Fatal("off unless the boolean true")
	}
}

func TestVaultNoteIsAlwaysSealedAndCiphertextOnly(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()

	n := w.note(vaultEnv(row.Id), nil)
	if !n.GetBool("sealed") || !core.IsVaultNote(n) {
		t.Fatal("a vault note is sealed whatever the author sent")
	}

	// a sealed note may be shared wider and stays author-only
	n = w.note(vaultEnv(row.Id), map[string]any{"visibility": core.PastoralVisibilityClergy, "sealed": true})
	if !n.GetBool("sealed") {
		t.Fatal("sealed vault note")
	}

	// the server refuses everything that is not a clv1 envelope for this key
	for name, c := range map[string]struct{ body, code string }{
		"plain text":  {"the family is struggling and asked for prayer", "validation_vault_body"},
		"wrong key":   {vaultEnv("zzzzzzzzzzzzzzz"), "validation_vault_key"},
		"bad version": {strings.Replace(vaultEnv(row.Id), "clv1", "clv2", 1), "validation_vault_body"},
	} {
		_, err := w.tryNote(c.body, nil)
		wantFieldErr(t, err, "body", c.code, name)
	}

	// an ordinary note is not touched by any of it
	plain := w.note("pray for the family", map[string]any{"vault": false})
	if plain.GetBool("sealed") || core.IsVaultNote(plain) || core.IsVaultNote(nil) {
		t.Fatal("ordinary note")
	}
}

func TestVaultNoteNeedsAnEnrolledAuthorInAnOptedInOrg(t *testing.T) {
	w := newVaultWorld(t)

	// no key row yet
	_, err := w.tryNote(vaultEnv("abcdefghijklmno"), nil)
	wantFieldErr(t, err, "body", "validation_vault_no_key", "no key")

	row := w.enroll()

	// another person's key
	_, _, err = core.SaveVaultKey(w.app, nil, w.holder, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap()})
	vaultMust(t, err)

	_, err = w.tryNote(vaultEnv(row.Id), map[string]any{"author": w.holder.Id})
	wantFieldErr(t, err, "body", "validation_vault_key", "not the author's key")

	// a visibility that is neither private nor sealed
	_, err = w.tryNote(vaultEnv(row.Id), map[string]any{"visibility": core.PastoralVisibilityClergy})
	wantFieldErr(t, err, "vault", "validation_vault_level", "level")

	// the org turned the vault off
	w.setVault(false)

	_, err = w.tryNote(vaultEnv(row.Id), nil)
	wantFieldErr(t, err, "vault", "validation_vault_disabled", "disabled")
}

func TestVaultNoteImmutableFlagAndVisibility(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	vn := w.note(vaultEnv(row.Id), nil)
	plain := w.note("ordinary", map[string]any{"vault": false})

	reload := func(id string) *core.Record {
		r, err := w.app.FindRecordById(w.notes, id)
		vaultMust(t, err)

		return r
	}

	// out of the vault
	r := reload(vn.Id)
	r.Set("vault", false)
	r.Set("body", "now plain")
	wantFieldErr(t, w.app.Save(r), "vault", "validation_vault_immutable", "immutable")

	// into the vault
	r = reload(plain.Id)
	r.Set("vault", true)
	r.Set("body", vaultEnv(row.Id))
	wantFieldErr(t, w.app.Save(r), "vault", "validation_vault_immutable", "immutable")

	// a wider visibility
	r = reload(vn.Id)
	r.Set("visibility", core.PastoralVisibilityClergy)
	wantFieldErr(t, w.app.Save(r), "visibility", "validation_vault_visibility", "keeps")

	// a plaintext edit
	r = reload(vn.Id)
	r.Set("body", "plain edit")
	wantFieldErr(t, w.app.Save(r), "body", "validation_vault_body", "plain")

	// unsealing is silently undone
	r = reload(vn.Id)
	r.Set("sealed", false)
	vaultMust(t, w.app.Save(r))

	if !reload(vn.Id).GetBool("sealed") {
		t.Fatal("a vault note stays sealed")
	}

	// a new envelope is an ordinary edit
	r = reload(vn.Id)
	next := vaultEnv(row.Id)
	r.Set("body", next)
	vaultMust(t, w.app.Save(r))

	if got := reload(vn.Id).GetString("body"); got != next {
		t.Fatalf("the new envelope is stored: %q", got)
	}
}

func TestVaultNoteSurvivesTheLossOfTheKeyRow(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	vn := w.note(vaultEnv(row.Id), nil)

	// erasure of the author deletes the key row; the ciphertext stays
	vaultMust(t, w.app.Delete(core.FindVaultKey(w.app, w.org.Id, w.author.Id)))

	reload := func() *core.Record {
		r, err := w.app.FindRecordById(w.notes, vn.Id)
		vaultMust(t, err)

		return r
	}

	// an edit that leaves the body, author and org alone still works
	r := reload()
	r.Set("archived", true)
	vaultMust(t, w.app.Save(r))

	// a new body, a new author or a new org needs the key row again
	r = reload()
	r.Set("body", vaultEnv(row.Id))
	wantFieldErr(t, w.app.Save(r), "body", "validation_vault_no_key", "no key")

	r = reload()
	r.Set("author", w.holder.Id)
	wantFieldErr(t, w.app.Save(r), "body", "validation_vault_no_key", "other author")
}

func TestBreakGlassIsRefusedForVaultNotes(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	vn := w.note(vaultEnv(row.Id), nil)
	plain := w.note("sealed but server-readable", map[string]any{"vault": false, "sealed": true})

	in := core.BreakGlassInput{
		Collection: w.notes.Name, RecordId: vn.Id, Basis: core.BreakGlassBasisSafety,
		Reason: "A child may be at risk and the author is unreachable.", Hours: 2,
	}

	_, err := core.RequestBreakGlass(w.app, nil, w.holder, in)
	wantVaultStatus(t, err, http.StatusConflict)

	if !strings.Contains(err.Error(), "vault notes") {
		t.Fatalf("the refusal says why: %v", err)
	}

	grants, _ := w.app.FindRecordsByFilter(core.CollectionNameBreakGlass, "recordId={:r}", "", 0, 0, map[string]any{"r": vn.Id})
	if len(grants) != 0 {
		t.Fatalf("no grant may exist for a vault note: %d", len(grants))
	}

	// an ordinary sealed note is unchanged
	in.RecordId = plain.Id

	if _, err = core.RequestBreakGlass(w.app, nil, w.holder, in); err != nil {
		t.Fatalf("ordinary break-glass: %v", err)
	}
}

func TestSealedReadMetaSaysFetchedForVaultNotes(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	vn := w.note(vaultEnv(row.Id), nil)
	plain := w.note("ordinary", map[string]any{"vault": false, "sealed": true})

	meta := core.SealedReadMeta("pastoral_notes", []*core.Record{plain}, []string{plain.Id}, nil, nil, false)
	if _, has := meta["vault"]; has || meta["orgId"] != nil || meta["grantId"] != "" || meta["superuser"] != nil {
		t.Fatalf("ordinary read: %v", meta)
	}

	if g, ok := meta["grantIds"].([]string); !ok || g == nil || len(g) != 0 {
		t.Fatalf("grantIds is an empty list, never null: %#v", meta["grantIds"])
	}

	meta = core.SealedReadMeta("pastoral_notes", []*core.Record{plain, vn}, []string{plain.Id, vn.Id},
		[]string{w.org.Id}, []string{"grant1"}, true)

	for k, want := range map[string]any{"vault": true, "fetched": true, "superuser": true, "orgId": w.org.Id, "grantId": "grant1"} {
		if meta[k] != want {
			t.Fatalf("%s = %v, want %v (%v)", k, meta[k], want, meta)
		}
	}

	// a vault note that was not among the fetched ids does not count
	meta = core.SealedReadMeta("pastoral_notes", []*core.Record{vn}, []string{plain.Id}, nil, nil, false)
	if _, has := meta["fetched"]; has {
		t.Fatalf("not fetched: %v", meta)
	}
}
