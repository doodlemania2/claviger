package core_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Security audit L3: a row is attributed to a subject by email only when the
// subject proved the address. An unverified sign-up must not get the pending
// invitations of whoever the address belongs to.
func TestDataExportEmailPathNeedsAVerifiedAddress(t *testing.T) {
	app := newExportApp(t)
	subject := newExportSubject(t, app, "alice@example.test")
	inviter := newExportSubject(t, app, "inviter@example.test")

	inv, _ := app.FindCollectionByNameOrId(core.CollectionNameInvitations)
	i := core.NewRecord(inv)
	i.Id = core.GenerateDefaultRandomId()
	i.Set("email", "alice@example.test")
	i.Set("invitedBy", inviter.Id)
	i.Set("status", "pending")
	i.SetRaw("created", types.NowDateTime())

	if err := app.UnsafeWithoutHooks().SaveNoValidate(i); err != nil {
		t.Fatal(err)
	}

	// unverified: nothing about the invitation
	subject.SetVerified(false)

	if err := app.Save(subject); err != nil {
		t.Fatal(err)
	}

	z := buildExport(t, app, subject)
	if rows := z.rows(t, core.CollectionNameInvitations); len(rows) != 0 || strings.Contains(z.all(), "alice@example.test\",\"invitedBy") {
		t.Fatalf("an unverified subject got an invitation: %v", rows)
	}

	// verified: the invitation is theirs
	subject.SetVerified(true)

	if err := app.Save(subject); err != nil {
		t.Fatal(err)
	}

	z = buildExport(t, app, subject)
	if rows := z.rows(t, core.CollectionNameInvitations); len(rows) != 1 || rows[0]["email"] != "alice@example.test" {
		t.Fatalf("a verified subject should get the invitation sent to them: %v", rows)
	}
}
