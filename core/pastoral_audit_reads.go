package core

import (
	"context"
	"slices"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// sealedReads is what a read of sealed notes touched: the note ids (capped),
// their orgs, the break-glass grants that let the reader in, and how many notes
// each grant opened.
type sealedReads struct {
	ids, orgIds, grantIds []string
	perGrant              map[string]int
}

// sealedReadCounts reports whether the read of r is audited: a sealed note
// that its own author is not reading.
func sealedReadCounts(r *Record, reader string) bool {
	if r == nil || !r.GetBool("sealed") {
		return false
	}

	return reader == "" || r.GetString("author") != reader
}

// add records the note and its org.
func (sr *sealedReads) add(r *Record) {
	if len(sr.ids) < pastoralReadAuditCap {
		sr.ids = append(sr.ids, r.Id)
	}

	if o := r.GetString("org"); o != "" && !slices.Contains(sr.orgIds, o) {
		sr.orgIds = append(sr.orgIds, o)
	}
}

// countGrant counts the note on the live break-glass grant that opens it, if any.
func (sr *sealedReads) countGrant(app App, col *Collection, r *Record, reader string, now time.Time) {
	g := LiveBreakGlass(app, col.Name, r.Id, reader, now)
	if g == nil {
		return
	}

	sr.perGrant[g.Id]++

	if !slices.Contains(sr.grantIds, g.Id) {
		sr.grantIds = append(sr.grantIds, g.Id)
	}
}

// scanSealedReads collects the audited sealed notes among recs.
func scanSealedReads(app App, col *Collection, recs []*Record, reader string, superuser bool) *sealedReads {
	sr := &sealedReads{perGrant: map[string]int{}}
	now := time.Now().UTC()

	for _, r := range recs {
		if !sealedReadCounts(r, reader) {
			continue
		}

		sr.add(r)

		if reader != "" && !superuser {
			sr.countGrant(app, col, r, reader, now)
		}
	}

	return sr
}

// writeSealedReadAudit writes the audit entry of a read of sealed notes and
// counts the reads on the grants, in one transaction.
func writeSealedReadAudit(app App, auth *Record, ip string, col *Collection, recs []*Record, sr *sealedReads, superuser bool) error {
	meta := sealedReadMeta(col.Name, recs, sr.ids, sr.orgIds, sr.grantIds, superuser)

	ctx := WithAuditContext(context.Background(), NewAuditActorFromRecord(auth), ip)

	entry := &AuditEntry{
		Action:         AuditActionRead,
		CollectionId:   col.Id,
		CollectionName: col.Name,
		RecordId:       sr.ids[0],
		Meta:           meta,
	}

	applyAuditContext(ctx, entry)

	return app.RunInTransaction(func(txApp App) error {
		if err := WriteAuditEntry(txApp, ctx, entry, nil); err != nil {
			return err
		}

		for id, n := range sr.perGrant {
			if _, err := txApp.DB().NewQuery("UPDATE {{" + CollectionNameBreakGlass + "}} SET {{readCount}} = COALESCE({{readCount}}, 0) + {:n} WHERE {{id}} = {:id}").
				Bind(dbx.Params{"n": n, "id": id}).Execute(); err != nil {
				return err
			}
		}

		return nil
	})
}
