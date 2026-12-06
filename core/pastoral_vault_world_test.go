package core_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// vaultWorld is a test app with one org that opted in to the author vault,
// three people (an author and a break-glass holder who are active members,
// and an outsider) and the pastoral notes collection.
type vaultWorld struct {
	t        *testing.T
	app      *tests.TestApp
	org      *core.Record
	notes    *core.Collection
	author   *core.Record
	holder   *core.Record
	outsider *core.Record
}

func vaultRand(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

func vaultWrap() string { return vaultRand(16) + "." + vaultRand(12) + "." + vaultRand(48) }

func vaultEnv(keyID string) string {
	return "clv1." + keyID + "." + vaultRand(12) + "." + vaultRand(48) + "." + vaultRand(12) + "." + vaultRand(40)
}

func vaultMust(t testing.TB, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

func newVaultWorld(t *testing.T) *vaultWorld {
	t.Helper()

	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	t.Setenv("CLAVIGER_KEK", base64.StdEncoding.EncodeToString(kek))
	t.Setenv("CLAVIGER_KEK_FILE", "")

	app, err := tests.NewTestApp()
	vaultMust(t, err)
	t.Cleanup(app.Cleanup)

	w := &vaultWorld{t: t, app: app}

	users, err := app.FindCollectionByNameOrId("users")
	vaultMust(t, err)

	mkUser := func(email string) *core.Record {
		r := core.NewRecord(users)
		r.SetEmail(email)
		r.SetPassword("password123")
		vaultMust(t, app.Save(r))

		return r
	}
	w.author, w.holder, w.outsider = mkUser("author@vault.test"), mkUser("holder@vault.test"), mkUser("out@vault.test")

	orgs, err := app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	vaultMust(t, err)

	w.org = core.NewRecord(orgs)
	w.org.Set("name", "Vault Parish")
	w.org.Set("slug", "vault-parish")
	vaultMust(t, app.Save(w.org))

	_, err = core.EnsurePastoralTags(app, nil, w.org)
	vaultMust(t, err)

	w.addMember(w.author, "member")
	w.addMember(w.holder, "member", core.PastoralTagBreakGlass)
	w.setVault(true)

	w.notes, err = core.CreatePastoralNotes(app, core.PastoralNotesOpts{})
	vaultMust(t, err)

	return w
}

func (w *vaultWorld) addMember(user *core.Record, role string, tags ...string) {
	w.t.Helper()

	members, err := w.app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	vaultMust(w.t, err)

	m := core.NewRecord(members)
	m.Set("org", w.org.Id)
	m.Set("user", user.Id)
	m.Set("role", role)
	m.Set("status", "active")

	var ids []string

	for _, name := range tags {
		tag, err := w.app.FindFirstRecordByFilter(core.CollectionNameOrgRoles, "org={:o} && name={:n}", dbx.Params{"o": w.org.Id, "n": name})
		vaultMust(w.t, err)

		ids = append(ids, tag.Id)
	}

	m.Set("tags", ids)
	vaultMust(w.t, w.app.Save(m))
}

func (w *vaultWorld) setVault(on any) {
	w.t.Helper()

	org, err := w.app.FindRecordById(core.CollectionNameOrgs, w.org.Id)
	vaultMust(w.t, err)

	org.Set("settings", map[string]any{core.PastoralVaultSetting: on})
	vaultMust(w.t, w.app.Save(org))

	w.org = org
}

// enroll saves a recovery-only vault for the author.
func (w *vaultWorld) enroll() *core.Record {
	w.t.Helper()

	row, created, err := core.SaveVaultKey(w.app, nil, w.author, core.VaultKeyInput{Org: w.org.Id, RecoveryWrap: vaultWrap()})
	vaultMust(w.t, err)

	if !created {
		w.t.Fatal("enroll must create the row")
	}

	return row
}

func (w *vaultWorld) note(body string, extra map[string]any) *core.Record {
	w.t.Helper()

	n, err := w.tryNote(body, extra)
	vaultMust(w.t, err)

	return n
}

func (w *vaultWorld) tryNote(body string, extra map[string]any) (*core.Record, error) {
	n := core.NewRecord(w.notes)
	n.Set("org", w.org.Id)
	n.Set("author", w.author.Id)
	n.Set("visibility", core.PastoralVisibilityPrivate)
	n.Set("vault", true)
	n.Set("body", body)

	for k, v := range extra {
		n.Set(k, v)
	}

	return n, w.app.Save(n)
}

func (w *vaultWorld) audit(action string) []*core.Record {
	w.t.Helper()

	rows, err := w.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action={:a}", "created,id", 0, 0, dbx.Params{"a": action})
	vaultMust(w.t, err)

	return rows
}

func toJSON(t testing.TB, v any) string {
	t.Helper()

	b, err := json.Marshal(v)
	vaultMust(t, err)

	return string(b)
}
