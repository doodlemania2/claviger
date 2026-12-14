package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Reads of sealed notes count on the break-glass grant that opened them (TDP-1047).

func (w *vaultWorld) grant(note, grantee *core.Record, mutate func(g *core.Record)) *core.Record {
	w.t.Helper()

	col, err := w.app.FindCollectionByNameOrId(core.CollectionNameBreakGlass)
	vaultMust(w.t, err)

	g := core.NewRecord(col)
	g.Set("collection", w.notes.Name)
	g.Set("recordId", note.Id)
	g.Set("org", w.org.Id)
	g.Set("grantee", grantee.Id)
	g.Set("reason", "pastoral emergency")
	g.Set("basis", core.BreakGlassBases[0])
	g.Set("hours", 2)
	g.Set("requestedAt", time.Now().Add(-2*time.Hour))
	g.Set("activeFrom", time.Now().Add(-time.Hour))
	g.Set("expires", time.Now().Add(time.Hour))
	g.Set("approvedBy", w.author.Id)

	if mutate != nil {
		mutate(g)
	}

	vaultMust(w.t, w.app.Save(g))

	return g
}

func (w *vaultWorld) readCount(g *core.Record) int {
	w.t.Helper()

	fresh, err := w.app.FindRecordById(core.CollectionNameBreakGlass, g.Id)
	vaultMust(w.t, err)

	return fresh.GetInt("readCount")
}

func TestSealedReadsCountOnTheOpeningGrant(t *testing.T) {
	w := newVaultWorld(t)
	sealed := w.note("sealed", map[string]any{"vault": false, "sealed": true})
	other := w.note("sealed too", map[string]any{"vault": false, "sealed": true})

	live := w.grant(sealed, w.holder, nil)
	unapproved := w.grant(other, w.holder, func(g *core.Record) { g.Set("approvedBy", "") })
	expired := w.grant(other, w.holder, func(g *core.Record) { g.Set("expires", time.Now().Add(-time.Minute)) })

	read := func(auth *core.Record, notes ...*core.Record) {
		t.Helper()

		vaultMust(t, core.AuditSealedNoteReadsAs(w.app, auth, "198.51.100.9", w.notes, notes))
	}

	read(w.holder, sealed)
	read(w.holder, sealed, other)

	if got := w.readCount(live); got != 2 {
		t.Fatalf("the live grant must count both reads, got %d", got)
	}

	if w.readCount(unapproved) != 0 || w.readCount(expired) != 0 {
		t.Fatal("a grant that is not live must not count reads")
	}

	rows := w.audit(core.AuditActionRead)
	if len(rows) != 2 {
		t.Fatalf("one entry per read, got %d", len(rows))
	}

	if meta := toJSON(t, rows[0].Get("meta")); !strings.Contains(meta, live.Id) || !strings.Contains(meta, sealed.Id) {
		t.Fatalf("the entry must name the grant and the note: %s", meta)
	}

	if meta := toJSON(t, rows[1].Get("meta")); strings.Contains(meta, unapproved.Id) || strings.Contains(meta, expired.Id) {
		t.Fatalf("the entry names a grant that did not open the note: %s", meta)
	}

	// the author, an anonymous caller and a superuser never count on a grant
	read(w.author, sealed)

	if w.readCount(live) != 2 {
		t.Fatal("the author's own read counted on the grant")
	}

	read(nil, sealed)

	super, err := w.app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	vaultMust(t, err)
	read(super, sealed)

	if w.readCount(live) != 2 {
		t.Fatal("an anonymous or superuser read counted on the grant")
	}

	// nothing sealed to audit: no entry at all
	before := len(w.audit(core.AuditActionRead))

	plain := w.note("plain", map[string]any{"vault": false})
	read(w.holder, plain)

	if len(w.audit(core.AuditActionRead)) != before {
		t.Fatal("a read of an unsealed note was audited")
	}
}
