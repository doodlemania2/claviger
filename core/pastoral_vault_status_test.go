package core_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func (w *vaultWorld) passkey(user *core.Record, credID string) {
	w.t.Helper()

	col, err := w.app.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
	vaultMust(w.t, err)

	r := core.NewRecord(col)
	r.Set("collectionRef", user.Collection().Id)
	r.Set("recordRef", user.Id)
	r.Set("credentialId", credID)
	r.Set("publicKey", "pk")
	vaultMust(w.t, w.app.Save(r))
}

func TestPastoralVaultStatusBeforeEnrollment(t *testing.T) {
	w := newVaultWorld(t)
	w.passkey(w.author, "cred-author")
	w.passkey(w.holder, "cred-holder")

	st, err := core.PastoralVaultStatus(w.app, w.author, w.org.Id)
	vaultMust(t, err)

	if !st.Enabled || st.Enrolled || st.KeyId != "" || st.RecoveryWrap != "" || st.Version != "" || st.Org != w.org.Id {
		t.Fatalf("status: %+v", st)
	}

	if st.Collection != core.DefaultPastoralNotesCollection || st.CollectionId != w.notes.Id {
		t.Fatalf("the status names the notes collection: %q %q", st.Collection, st.CollectionId)
	}

	// only the caller's own passkeys are offered for the PRF prompt
	if !slices.Equal(st.CredentialIds, []string{"cred-author"}) {
		t.Fatalf("credential ids: %v", st.CredentialIds)
	}

	// the slug works as the org reference
	if st, err = core.PastoralVaultStatus(w.app, w.author, "vault-parish"); err != nil || st.Org != w.org.Id {
		t.Fatalf("by slug: %v", err)
	}
}

func TestPastoralVaultStatusRefusals(t *testing.T) {
	w := newVaultWorld(t)
	super, err := w.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	vaultMust(t, err)

	for name, c := range map[string]struct {
		auth   *core.Record
		org    string
		status int
	}{
		"no caller":     {nil, w.org.Id, http.StatusForbidden},
		"superuser":     {super, w.org.Id, http.StatusForbidden},
		"non-member":    {w.outsider, w.org.Id, http.StatusNotFound},
		"unknown org":   {w.author, "nosuchorg", http.StatusNotFound},
		"empty org ref": {w.author, "", http.StatusNotFound},
	} {
		_, err := core.PastoralVaultStatus(w.app, c.auth, c.org)
		if err == nil {
			t.Fatalf("%s must be refused", name)
		}

		wantVaultStatus(t, err, c.status)
	}

	// the feature does not exist for an org that did not opt in
	w.setVault(false)

	_, err = core.PastoralVaultStatus(w.app, w.author, w.org.Id)
	wantVaultStatus(t, err, http.StatusNotFound)
}

func TestPastoralVaultStatusOfAnEnrolledAuthor(t *testing.T) {
	w := newVaultWorld(t)

	prf, cred := vaultWrap(), vaultRand(32)

	row, _, err := w.save(core.VaultKeyInput{PRFWrap: prf, PRFCredentialId: cred})
	vaultMust(t, err)

	st, err := core.PastoralVaultStatus(w.app, w.author, w.org.Id)
	vaultMust(t, err)

	if !st.Enrolled || st.KeyId != row.Id || st.PRFWrap != prf || st.PRFCredentialId != cred ||
		st.RecoveryWrap != row.GetString("recoveryWrap") || st.Version != core.VaultKeyVersion(row) {
		t.Fatalf("status: %+v", st)
	}

	// the PRF slot names a passkey the person does not have (any more)
	if st.PRFCredentialPresent {
		t.Fatal("a slot whose passkey is gone must be reported")
	}

	// a passkey of another person does not make the slot live
	w.passkey(w.holder, "cred-holder")

	if st, _ = core.PastoralVaultStatus(w.app, w.author, w.org.Id); st.PRFCredentialPresent {
		t.Fatal("another person's passkey must not count")
	}

	w.passkey(w.author, cred)

	if st, _ = core.PastoralVaultStatus(w.app, w.author, w.org.Id); !st.PRFCredentialPresent || !slices.Contains(st.CredentialIds, cred) {
		t.Fatalf("the person's own passkey: %+v", st)
	}

	// a recovery-only vault has no PRF slot to check
	w2 := newVaultWorld(t)
	w2.enroll()

	if st, _ = core.PastoralVaultStatus(w2.app, w2.author, w2.org.Id); st.PRFCredentialId != "" || st.PRFCredentialPresent {
		t.Fatalf("recovery-only: %+v", st)
	}
}

func TestPastoralVaultStatusOfAnOrgThatOptedOutAfterEnrolling(t *testing.T) {
	w := newVaultWorld(t)
	w.enroll()
	w.setVault(false)

	st, err := core.PastoralVaultStatus(w.app, w.author, w.org.Id)
	if err != nil || st.Enabled || !st.Enrolled {
		t.Fatalf("an enrolled author still sees their vault: %v %+v", err, st)
	}

	// the other member has no vault and the feature is off for the org
	_, err = core.PastoralVaultStatus(w.app, w.holder, w.org.Id)
	wantVaultStatus(t, err, http.StatusNotFound)
}

func TestFindVaultKeyIsPerPersonAndOrg(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()

	if got := core.FindVaultKey(w.app, w.org.Id, w.author.Id); got == nil || got.Id != row.Id {
		t.Fatal("the author's own row")
	}

	if core.FindVaultKey(w.app, w.org.Id, w.holder.Id) != nil || core.FindVaultKey(w.app, "otherorg", w.author.Id) != nil {
		t.Fatal("no row for another person or org")
	}
}
