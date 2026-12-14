package core_test

import (
	"errors"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// Recovery standing end to end through IssueRecovery and ConfirmRecovery
// (TDP-1047): an imposed or fresh membership gives no standing.

type recWorld struct {
	*trWorld
	eve *core.Record // an admin whose membership is brand new
}

func newRecWorld(t *testing.T) *recWorld {
	t.Helper()

	w := newTrWorld(t)

	users := mustCol(t, w.app, "users")
	users.WebAuthn.Enabled = true
	mustSave(t, w.app, users)

	// everybody already in the fixture is long-standing
	age(t, w, time.Now().AddDate(0, 0, -60))

	eve := covUser(t, w, "eve@x.test")
	m := w.addMember(t, w.org1, eve, core.OrgRoleAdmin, core.OrgStatusActive)
	m.Set("source", core.OrgSourceManual)
	mustSave(t, w.app, m)

	return &recWorld{trWorld: w, eve: eve}
}

func age(t *testing.T, w *trWorld, created time.Time) {
	t.Helper()

	if _, err := w.app.DB().Update(core.CollectionNameOrgMembers,
		dbx.Params{"created": created.UTC().Format("2006-01-02 15:04:05.000Z"), "source": core.OrgSourceManual},
		dbx.NewExp("1=1")).Execute(); err != nil {
		t.Fatal(err)
	}
}

func wantOrgStatus(t *testing.T, err error, status int, msg string) {
	t.Helper()

	var oe *core.OrgError
	if !errors.As(err, &oe) || oe.Status != status {
		t.Fatalf("%s: want org error %d, got %v", msg, status, err)
	}
}

func TestIssueRecoveryTargetStanding(t *testing.T) {
	w := newRecWorld(t)
	alice := w.actor(w.alice, w.org1)
	in := core.RecoveryInput{User: w.bob.Id, Verification: core.RecoveryVerificationKnownBySight}

	// bob, long-standing: a code is issued
	res, err := core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	if err != nil {
		t.Fatal(err)
	}

	if res.Pending || len(res.Code) != 10 || res.Target.Id != w.bob.Id {
		t.Fatalf("unexpected result: pending=%v code=%q", res.Pending, res.Code)
	}

	// a manual membership younger than the floor gives no standing: same answer as a non-member
	age(t, w.trWorld, time.Now().Add(-time.Hour))

	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 404, "imposed membership")

	// the answer is the same for somebody who is not in the org at all
	in.User = w.dora.Id
	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 404, "non-member")

	// an unknown account id
	in.User = "nosuchuser00000"
	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 404, "unknown user")
}

func TestIssueRecoveryRefusals(t *testing.T) {
	w := newRecWorld(t)
	alice, bob := w.actor(w.alice, w.org1), w.actor(w.bob, w.org1)
	ok := core.RecoveryInput{User: w.bob.Id, Verification: core.RecoveryVerificationIDChecked}

	_, err := core.IssueRecovery(w.app, w.ctx, bob, w.org1, core.RecoveryInput{User: w.alice.Id, Verification: core.RecoveryVerificationIDChecked})
	wantOrgStatus(t, err, 403, "plain member is not staff")

	in := ok
	in.Channel = "pigeon"
	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 400, "channel")

	in = ok
	in.Verification = ""
	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 400, "verification")

	in = ok
	in.User = w.alice.Id
	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, in)
	wantOrgStatus(t, err, 400, "self")

	// passkeys off: nothing to recover into
	users := mustCol(t, w.app, "users")
	users.WebAuthn.Enabled = false
	mustSave(t, w.app, users)

	_, err = core.IssueRecovery(w.app, w.ctx, alice, w.org1, ok)
	wantOrgStatus(t, err, 400, "passkeys disabled")
}

func TestConfirmRecoveryConfirmerRules(t *testing.T) {
	w := newRecWorld(t)
	alice := w.actor(w.alice, w.org1)

	// carol is an admin, so recovering her needs a second staff member
	res, err := core.IssueRecovery(w.app, w.ctx, alice, w.org1,
		core.RecoveryInput{User: w.carol.Id, Verification: core.RecoveryVerificationKnownBySight})
	if err != nil {
		t.Fatal(err)
	}

	if !res.Pending || res.Code != "" {
		t.Fatalf("an elevated target must stay pending without a code: %+v", res)
	}

	id := res.Record.Id

	_, err = core.ConfirmRecovery(w.app, w.ctx, alice, w.org1, id)
	wantOrgStatus(t, err, 403, "the issuer confirming")

	_, err = core.ConfirmRecovery(w.app, w.ctx, w.actor(w.carol, w.org1), w.org1, id)
	wantOrgStatus(t, err, 403, "the target confirming")

	_, err = core.ConfirmRecovery(w.app, w.ctx, w.actor(w.eve, w.org1), w.org1, id)
	wantOrgStatus(t, err, 403, "a fresh membership confirming")

	// once eve has stood for two weeks she may
	age(t, w.trWorld, time.Now().AddDate(0, 0, -60))

	confirmed, err := core.ConfirmRecovery(w.app, w.ctx, w.actor(w.eve, w.org1), w.org1, id)
	if err != nil {
		t.Fatal(err)
	}

	if confirmed.Pending || len(confirmed.Code) != 10 {
		t.Fatalf("confirmed result: %+v", confirmed)
	}

	// a request is confirmed once
	_, err = core.ConfirmRecovery(w.app, w.ctx, w.actor(w.eve, w.org1), w.org1, id)
	wantOrgStatus(t, err, 409, "second confirmation")

	// an unknown request and a request of another org
	_, err = core.ConfirmRecovery(w.app, w.ctx, alice, w.org1, "nosuchrequest00")
	wantOrgStatus(t, err, 404, "unknown request")
}

func TestConfirmRecoveryTargetLostStanding(t *testing.T) {
	w := newRecWorld(t)
	alice := w.actor(w.alice, w.org1)

	res, err := core.IssueRecovery(w.app, w.ctx, alice, w.org1,
		core.RecoveryInput{User: w.carol.Id, Verification: core.RecoveryVerificationKnownBySight})
	if err != nil {
		t.Fatal(err)
	}

	// eve has stood long enough by now, but between issue and confirmation carol is suspended
	age(t, w.trWorld, time.Now().AddDate(0, 0, -60))

	if _, err := w.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"status": core.OrgStatusSuspended},
		dbx.HashExp{"org": w.org1.Id, "user": w.carol.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	_, err = core.ConfirmRecovery(w.app, w.ctx, w.actor(w.eve, w.org1), w.org1, res.Record.Id)
	wantOrgStatus(t, err, 409, "target without standing")
}

func TestRecoveryStaffSuperuserNeedsNoStanding(t *testing.T) {
	w := newRecWorld(t)

	su := core.NewRecord(mustCol(t, w.app, core.CollectionNameSuperusers))
	su.SetEmail("su2@x.test")
	su.SetPassword("password123")
	mustSave(t, w.app, su)

	actor := &core.OrgActor{Superuser: true, Record: su}

	res, err := core.IssueRecovery(w.app, w.ctx, actor, w.org1,
		core.RecoveryInput{User: w.carol.Id, Verification: core.RecoveryVerificationOther})
	if err != nil {
		t.Fatal(err)
	}

	// a superuser confirms with no membership at all
	if _, err := core.ConfirmRecovery(w.app, w.ctx, &core.OrgActor{Superuser: true, Record: su}, w.org1, res.Record.Id); err == nil {
		t.Fatal("the issuer confirmed their own request")
	}

	confirmed, err := core.ConfirmRecovery(w.app, w.ctx, w.actor(w.eve, w.org1), w.org1, res.Record.Id)
	wantOrgStatus(t, err, 403, "fresh eve")
	_ = confirmed

	other := core.NewRecord(mustCol(t, w.app, core.CollectionNameSuperusers))
	other.SetEmail("su3@x.test")
	other.SetPassword("password123")
	mustSave(t, w.app, other)

	if c, err := core.ConfirmRecovery(w.app, w.ctx, &core.OrgActor{Superuser: true, Record: other}, w.org1, res.Record.Id); err != nil || len(c.Code) != 10 {
		t.Fatalf("a second superuser could not confirm: %v", err)
	}
}
