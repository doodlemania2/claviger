package core_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

func (w *vaultWorld) requestAs(auth *core.Record) *core.RequestEvent {
	req := httptest.NewRequest("GET", "/api/collections/"+w.notes.Name+"/records", nil)
	req.RemoteAddr = "198.51.100.7:4000"

	return &core.RequestEvent{App: w.app, Event: router.Event{Request: req}, Auth: auth}
}

func TestSealedNoteReadsAreAuditedAsFetched(t *testing.T) {
	w := newVaultWorld(t)
	row := w.enroll()
	vn := w.note(vaultEnv(row.Id), nil)
	sealed := w.note("sealed, readable by the server", map[string]any{"vault": false, "sealed": true})
	open := w.note("not sealed", map[string]any{"vault": false})

	// the author's own reads and unsealed notes leave no entry
	vaultMust(t, core.AuditSealedNoteReads(w.app, w.requestAs(w.author), w.notes, []*core.Record{vn, sealed, open}))
	vaultMust(t, core.AuditSealedNoteReads(w.app, w.requestAs(w.holder), w.notes, []*core.Record{open, nil}))

	if n := len(w.audit(core.AuditActionRead)); n != 0 {
		t.Fatalf("no entry expected, got %d", n)
	}

	// somebody else fetching a vault note and a sealed note: one entry that
	// says "fetched" for the vault note and never claims a decryption
	vaultMust(t, core.AuditSealedNoteReads(w.app, w.requestAs(w.holder), w.notes, []*core.Record{vn, sealed, open}))

	rows := w.audit(core.AuditActionRead)
	if len(rows) != 1 {
		t.Fatalf("read entries: %d", len(rows))
	}

	meta := toJSON(t, rows[0].Get("meta"))
	for _, want := range []string{vn.Id, sealed.Id, w.org.Id, `"vault":true`, `"fetched":true`} {
		if !strings.Contains(meta, want) {
			t.Fatalf("meta lacks %s: %s", want, meta)
		}
	}

	if strings.Contains(meta, open.Id) || strings.Contains(meta, `"superuser"`) {
		t.Fatalf("meta: %s", meta)
	}

	if rows[0].GetString("actorId") != w.holder.Id || rows[0].GetString("ip") == "" {
		t.Fatal("the entry names the reader and the address")
	}

	// a superuser's fetch is marked as such
	super, err := w.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	vaultMust(t, err)
	vaultMust(t, core.AuditSealedNoteReads(w.app, w.requestAs(super), w.notes, []*core.Record{vn}))

	rows = w.audit(core.AuditActionRead)

	supers := 0
	for _, r := range rows {
		if strings.Contains(toJSON(t, r.Get("meta")), `"superuser":true`) {
			supers++
		}
	}

	if len(rows) != 2 || supers != 1 {
		t.Fatalf("one superuser entry: %v", rows)
	}
}

func TestSealedNoteReadAuditIgnoresWhatIsNotPastoral(t *testing.T) {
	w := newVaultWorld(t)
	users, _ := w.app.FindCollectionByNameOrId("users")
	vn := w.note(vaultEnv(w.enroll().Id), nil)

	// no request, or a collection that is not a pastoral one
	vaultMust(t, core.AuditSealedNoteReads(w.app, nil, w.notes, []*core.Record{vn}))
	vaultMust(t, core.AuditSealedNoteReads(w.app, w.requestAs(w.holder), users, []*core.Record{vn}))

	if n := len(w.audit(core.AuditActionRead)); n != 0 {
		t.Fatalf("entries: %d", n)
	}
}
