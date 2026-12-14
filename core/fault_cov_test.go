package core_test

import (
	"errors"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/types"
)

// Storage failures inside the transactions of the org, SCIM, consent and audit
// code: every one of them must come back as an error and leave nothing half
// done (TDP-1047).

func execSQL(t *testing.T, app core.App, q string) {
	t.Helper()

	if strings.Contains(q, "CREATE TRIGGER") {
		tests.SkipOnPostgres(t, "injects a write failure with a SQLite trigger (no Postgres equivalent)")
	}

	if _, err := app.DB().NewQuery(q).Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptedTransferFailsCleanlyWhenTheMembershipCannotBeSaved(t *testing.T) {
	w := newTrWorld(t)
	tr := w.start(t, w.alice, w.bob, "suspend")

	boom := errors.New("disk full")

	w.app.OnRecordCreate(core.CollectionNameOrgMembers).Bind(&hook.Handler[*core.RecordEvent]{
		Id: "covFailMembers",
		Func: func(e *core.RecordEvent) error {
			if e.Record.GetString("org") == w.org2.Id {
				return boom
			}

			return e.Next()
		},
	})

	if _, err := core.AcceptOrgTransfer(w.app, w.ctx, w.bob, tr); err == nil {
		t.Fatal("the accept succeeded although the membership could not be saved")
	}

	// nothing moved: the source is active, the transfer still pending
	if m, err := core.FindOrgMember(w.app, w.org1.Id, w.bob.Id); err != nil || m.GetString("status") != core.OrgStatusActive {
		t.Fatalf("the source membership changed: %v %v", m, err)
	}

	if _, err := core.FindOrgMember(w.app, w.org2.Id, w.bob.Id); err == nil {
		t.Fatal("a membership appeared in the target org")
	}

	fresh, _ := w.app.FindRecordById(core.CollectionNameOrgTransfers, tr.Id)
	if fresh.GetString("state") != core.OrgTransferPending {
		t.Fatalf("the transfer is %s", fresh.GetString("state"))
	}
}

func TestAcceptedTransferFailsCleanlyWhenTheAgeCannotBeCarried(t *testing.T) {
	w := newTrWorld(t)
	tr := w.start(t, w.alice, w.bob, "suspend")

	execSQL(t, w.app, `CREATE TRIGGER cov_no_created_update BEFORE UPDATE OF created ON _orgMembers
		BEGIN SELECT RAISE(ABORT, 'created is frozen'); END`)

	if _, err := core.AcceptOrgTransfer(w.app, w.ctx, w.bob, tr); err == nil {
		t.Fatal("the accept succeeded although the age could not be carried over")
	}

	if _, err := core.FindOrgMember(w.app, w.org2.Id, w.bob.Id); err == nil {
		t.Fatal("a half-built membership was left in the target org")
	}
}

func TestUpgradeConsentOwnRulesReportsASaveFailure(t *testing.T) {
	w := newTrWorld(t)

	col, _ := w.app.FindCollectionByNameOrId(core.CollectionNameConsents)
	col.ListRule = types.Pointer(`@request.auth.id != ""`)
	if err := w.app.SaveNoValidate(col); err != nil {
		t.Fatal(err)
	}

	w.app.OnModelUpdate().Bind(&hook.Handler[*core.ModelEvent]{
		Id: "covFailCollections",
		Func: func(e *core.ModelEvent) error {
			if c, ok := e.Model.(*core.Collection); ok && c.Name == core.CollectionNameConsents {
				return errors.New("read-only schema")
			}

			return e.Next()
		},
	})

	if n, err := core.UpgradeConsentOwnRules(w.app); err == nil || !strings.Contains(err.Error(), "read-only schema") || n != 0 {
		t.Fatalf("the failure must be returned with nothing counted, got %d %v", n, err)
	}
}

func TestCreateInvitationReturnsAStorageError(t *testing.T) {
	f := newOrgFixture(t)

	// the stamp of creation is unreadable: the room check cannot count the recent
	// invitations and must refuse, not allow (the stale-invitation sweep before it still runs)
	if _, err := f.app.DB().NewQuery("DROP INDEX IF EXISTS idx_invitations_created").Execute(); err != nil {
		t.Fatal(err)
	}

	execSQL(t, f.app, "ALTER TABLE _invitations DROP COLUMN created")

	_, _, err := core.CreateInvitation(f.app, nil, f.actor(t, f.org1, f.alice), f.org1, core.InvitationInput{Email: "room@x.test"})
	if err == nil {
		t.Fatal("an invitation was created without being able to count the recent ones")
	}

	if !strings.Contains(err.Error(), "created") {
		t.Fatalf("the failure did not come from the room check: %v", err)
	}

	if oe, ok := core.AsOrgError(err); ok && (oe.Status == 429 || oe.Status == 409) {
		t.Fatalf("a storage failure was reported as a limit: %v", err)
	}
}

func TestSealedReadAuditFailuresAreReturned(t *testing.T) {
	w := newVaultWorld(t)
	sealed := w.note("sealed", map[string]any{"vault": false, "sealed": true})
	w.grant(sealed, w.holder, nil)

	read := func() error {
		return core.AuditSealedNoteReadsAs(w.app, w.holder, "198.51.100.9", w.notes, []*core.Record{sealed})
	}

	// the counter cannot be updated: the whole transaction, entry included, rolls back
	execSQL(t, w.app, `CREATE TRIGGER cov_no_read_count BEFORE UPDATE ON _breakGlass
		BEGIN SELECT RAISE(ABORT, 'counter is frozen'); END`)

	if err := read(); err == nil {
		t.Fatal("a failed counter update was swallowed")
	}

	if n := len(w.audit(core.AuditActionRead)); n != 0 {
		t.Fatalf("the audit entry survived the rollback: %d", n)
	}

	execSQL(t, w.app, "DROP TRIGGER cov_no_read_count")

	// the entry cannot be written
	execSQL(t, w.app, `CREATE TRIGGER cov_no_audit BEFORE INSERT ON _auditLog
		BEGIN SELECT RAISE(ABORT, 'audit is frozen'); END`)

	if err := read(); err == nil {
		t.Fatal("a failed audit write was swallowed")
	}

	got, _ := w.app.FindFirstRecordByFilter(core.CollectionNameBreakGlass, "recordId={:r}", dbx.Params{"r": sealed.Id})
	if got.GetInt("readCount") != 0 {
		t.Fatalf("a read that could not be audited was counted: %d", got.GetInt("readCount"))
	}
}

func TestSCIMCreateUserConflictAfterARace(t *testing.T) {
	w := newTrWorld(t)

	// somebody else registers the same address between the lookup and the save
	racing := false

	w.app.OnRecordCreate("users").Bind(&hook.Handler[*core.RecordEvent]{
		Id: "covRace",
		Func: func(e *core.RecordEvent) error {
			if racing || e.Record.Email() != "race@x.test" {
				return e.Next()
			}

			racing = true

			other := core.NewRecord(e.Record.Collection())
			other.SetEmail("race@x.test")
			other.SetPassword("password123")

			if err := e.App.Save(other); err != nil {
				return err
			}

			return errors.New("unique constraint failed")
		},
	})

	_, _, err := core.SCIMCreateUser(w.app, w.ctx, w.org1, core.SCIMUserAttrs{UserName: sp("race@x.test")})

	se := core.AsSCIMError(err)
	if se == nil || se.Status != 409 {
		t.Fatalf("a lost race must be a 409 uniqueness error, got %v", err)
	}
}
