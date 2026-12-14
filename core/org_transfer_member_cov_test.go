package core_test

import (
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// An accepted transfer keeps the age of the membership it replaces and treats a
// row that predates the source field as a manual one (TDP-1047).
func TestOrgTransferMemberKeepsAgeAndDefaultsSource(t *testing.T) {
	w := newTrWorld(t)
	old := time.Now().UTC().AddDate(0, -2, 0).Truncate(time.Second)

	if _, err := w.app.DB().Update(core.CollectionNameOrgMembers,
		dbx.Params{"source": "", "created": old.Format("2006-01-02 15:04:05.000Z")},
		dbx.HashExp{"org": w.org1.Id, "user": w.bob.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	tr := w.start(t, w.alice, w.bob, "suspend")
	if _, err := core.AcceptOrgTransfer(w.app, w.ctx, w.bob, tr); err != nil {
		t.Fatal(err)
	}

	dst, err := core.FindOrgMember(w.app, w.org2.Id, w.bob.Id)
	if err != nil {
		t.Fatal(err)
	}

	if got := dst.GetString("source"); got != core.OrgSourceManual {
		t.Fatalf("a source-less row must move as manual, got %q", got)
	}

	if got := dst.GetDateTime("created").Time(); got.Sub(old).Abs() > time.Minute {
		t.Fatalf("the moved membership lost its age: created %v, want about %v", got, old)
	}
}
