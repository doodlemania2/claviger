package core

import (
	"context"

	"ganigeorgiev.com/pocketbase/dbx"
)

// createTransferredMember creates the membership in the target org that an
// accepted transfer produces (inside the accept transaction).
func createTransferredMember(txApp App, ctx context.Context, members *Collection, toOrg, person string, src *Record) (*Record, error) {
	dst := NewRecord(members)
	dst.Set("org", toOrg)
	dst.Set("user", person)
	dst.Set("role", OrgRoleMember)
	dst.Set("status", OrgStatusActive)

	// the membership keeps the source and the age of the one it replaces: a
	// long-standing member is not locked out of staff recovery for two weeks
	// by the move, and a fresh manual add does not become an old one
	srcSource := src.GetString("source")
	if srcSource == "" {
		srcSource = OrgSourceManual
	}

	dst.Set("source", srcSource)

	if err := saveOrgRecord(txApp, ctx, dst); err != nil {
		return nil, err
	}

	// the autodate field stamps "now" on create, so the age is carried over
	// by a direct update
	if c := src.GetDateTime("created"); !c.IsZero() {
		if _, err := txApp.NonconcurrentDB().Update(CollectionNameOrgMembers,
			dbx.Params{"created": c.String()}, dbx.HashExp{"id": dst.Id}).Execute(); err != nil {
			return nil, err
		}
	}

	return dst, nil
}
