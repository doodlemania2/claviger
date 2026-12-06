package core_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

func wantVaultStatus(t *testing.T, err error, status int) {
	t.Helper()

	var oe *core.OrgError
	if !errors.As(err, &oe) || oe.Status != status {
		t.Fatalf("want an org error with status %d, got %v", status, err)
	}
}

func (w *vaultWorld) save(in core.VaultKeyInput) (*core.Record, bool, error) {
	if in.Org == "" {
		in.Org = w.org.Id
	}

	if in.RecoveryWrap == "" {
		in.RecoveryWrap = vaultWrap()
	}

	return core.SaveVaultKey(w.app, nil, w.author, in)
}

func TestSaveVaultKeyEnrollThenReplaceKeepsTheRow(t *testing.T) {
	w := newVaultWorld(t)

	first, created, err := w.save(core.VaultKeyInput{})
	if err != nil || !created || first.Id == "" {
		t.Fatalf("enroll: %v %v", created, err)
	}

	if first.GetString("org") != w.org.Id || first.GetString("user") != w.author.Id {
		t.Fatal("the row belongs to the caller in this org")
	}

	version := core.VaultKeyVersion(first)
	newWrap := vaultWrap()

	second, created, err := w.save(core.VaultKeyInput{RecoveryWrap: newWrap, Expect: version})
	if err != nil || created || second.Id != first.Id {
		t.Fatalf("replace: %v %v", created, err)
	}

	stored := core.FindVaultKey(w.app, w.org.Id, w.author.Id)
	if stored.GetString("recoveryWrap") != newWrap {
		t.Fatal("the replace must store the new wrap (claimVaultRow's blanking is rolled into the save)")
	}

	if core.VaultKeyVersion(stored) == version {
		t.Fatal("the version must move on after a replace")
	}

	for _, action := range []string{core.AuditActionVaultEnroll, core.AuditActionVaultReplace} {
		rows := w.audit(action)
		if len(rows) != 1 {
			t.Fatalf("%s entries: %d", action, len(rows))
		}

		meta := toJSON(t, rows[0].Get("meta"))
		if !strings.Contains(meta, w.org.Id) || !strings.Contains(meta, first.Id) || !strings.Contains(meta, `"prfSlot":false`) ||
			strings.Contains(meta, newWrap) {
			t.Fatalf("%s meta: %s", action, meta)
		}
	}

	for _, a := range []string{core.AuditActionVaultDirectCreate, core.AuditActionVaultDirectUpdate} {
		if n := len(w.audit(a)); n != 0 {
			t.Fatalf("SaveVaultKey writes its own entries, not %s (%d)", a, n)
		}
	}
}

func TestSaveVaultKeyRefusals(t *testing.T) {
	w := newVaultWorld(t)
	super, err := w.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	vaultMust(t, err)

	good := core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap()}

	for name, c := range map[string]struct {
		auth   *core.Record
		in     core.VaultKeyInput
		status int
	}{
		"no caller":       {nil, good, http.StatusForbidden},
		"superuser":       {super, good, http.StatusForbidden},
		"not a member":    {w.outsider, good, http.StatusNotFound},
		"unknown org":     {w.author, core.VaultKeyInput{Org: "nosuchorg", RecoveryWrap: vaultWrap()}, http.StatusNotFound},
		"no recovery":     {w.author, core.VaultKeyInput{Org: w.org.Id}, http.StatusBadRequest},
		"prf without id":  {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap(), PRFWrap: vaultWrap()}, http.StatusBadRequest},
		"id without prf":  {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap(), PRFCredentialId: vaultRand(32)}, http.StatusBadRequest},
		"short prf wrap":  {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap(), PRFWrap: "a.b.c", PRFCredentialId: vaultRand(32)}, http.StatusBadRequest},
		"bad credential":  {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap(), PRFWrap: vaultWrap(), PRFCredentialId: "not base64!"}, http.StatusBadRequest},
		"replace no row":  {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap(), Expect: "abc"}, http.StatusConflict},
		"member by slug":  {w.outsider, core.VaultKeyInput{Org: w.org.Get("slug").(string), RecoveryWrap: vaultWrap()}, http.StatusNotFound},
		"recovery is bad": {w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: "my secret recovery key"}, http.StatusBadRequest},
	} {
		if _, _, err := core.SaveVaultKey(w.app, nil, c.auth, c.in); err == nil {
			t.Fatalf("%s must be refused", name)
		} else {
			wantVaultStatus(t, err, c.status)
		}
	}

	if core.FindVaultKey(w.app, w.org.Id, w.author.Id) != nil {
		t.Fatal("a refused save must not leave a row")
	}

	w.setVault(false)
	_, _, err = core.SaveVaultKey(w.app, nil, w.author, good)
	wantVaultStatus(t, err, http.StatusNotFound)
}

func TestSaveVaultKeyIsCompareAndSwap(t *testing.T) {
	w := newVaultWorld(t)
	row, _, err := w.save(core.VaultKeyInput{})
	vaultMust(t, err)

	before := row.GetString("recoveryWrap")

	// a second enroll (two tabs) is a 409 and changes nothing
	_, _, err = w.save(core.VaultKeyInput{})
	wantVaultStatus(t, err, http.StatusConflict)

	// a replace against a stale version too
	_, _, err = w.save(core.VaultKeyInput{Expect: "0123"})
	wantVaultStatus(t, err, http.StatusConflict)

	if core.FindVaultKey(w.app, w.org.Id, w.author.Id).GetString("recoveryWrap") != before {
		t.Fatal("a refused write must leave the row alone")
	}

	// the version a replace carries is single-use
	v := core.VaultKeyVersion(row)

	if _, _, err = w.save(core.VaultKeyInput{Expect: v}); err != nil {
		t.Fatal(err)
	}

	_, _, err = w.save(core.VaultKeyInput{Expect: v})
	wantVaultStatus(t, err, http.StatusConflict)
}

func TestCheckVaultExpect(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	version := core.VaultKeyVersion(row)

	if err := core.CheckVaultExpect(nil, ""); err != nil {
		t.Fatalf("enroll with no row: %v", err)
	}

	if err := core.CheckVaultExpect(row, version); err != nil {
		t.Fatalf("replace with the current version: %v", err)
	}

	wantVaultStatus(t, core.CheckVaultExpect(row, ""), http.StatusConflict)
	wantVaultStatus(t, core.CheckVaultExpect(nil, version), http.StatusConflict)
	wantVaultStatus(t, core.CheckVaultExpect(row, version[:len(version)-1]+"x"), http.StatusConflict)
}

func TestClaimVaultRowOnlyMatchesTheSlotsItRead(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()

	// a concurrent writer changed the slots after this copy was read
	other := core.FindVaultKey(w.app, w.org.Id, w.author.Id)
	other.Set("recoveryWrap", vaultWrap())
	vaultMust(t, w.app.Save(other))

	wantVaultStatus(t, core.ClaimVaultRow(w.app, row), http.StatusConflict)

	// the stored row is what the other writer left
	if got := core.FindVaultKey(w.app, w.org.Id, w.author.Id); got.GetString("recoveryWrap") != other.GetString("recoveryWrap") {
		t.Fatal("a refused claim must not change the row")
	}

	// a claim on the current copy wins
	if err := core.ClaimVaultRow(w.app, core.FindVaultKey(w.app, w.org.Id, w.author.Id)); err != nil {
		t.Fatalf("claim: %v", err)
	}
}

func TestSaveVaultKeyLosingTheEnrollRaceIs409(t *testing.T) {
	w := newVaultWorld(t)
	keys, err := w.app.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys)
	vaultMust(t, err)

	// another writer commits its row after the read and before the insert
	// (PostgreSQL READ COMMITTED); the unique (org, user) index decides
	w.app.OnRecordCreateExecute(core.CollectionNamePastoralVaultKeys).BindFunc(func(e *core.RecordEvent) error {
		_, err := e.App.NonconcurrentDB().Insert(keys.Name, dbx.Params{
			"id": "racewinner00001", "org": w.org.Id, "user": w.author.Id, "recoveryWrap": vaultWrap(),
		}).Execute()
		if err != nil {
			return err
		}

		return e.Next()
	})

	_, _, err = w.save(core.VaultKeyInput{})
	wantVaultStatus(t, err, http.StatusConflict)

	// the whole attempt rolled back: no row and no enroll entry
	if core.FindVaultKey(w.app, w.org.Id, w.author.Id) != nil || len(w.audit(core.AuditActionVaultEnroll)) != 0 {
		t.Fatal("the losing writer must leave nothing behind")
	}
}
