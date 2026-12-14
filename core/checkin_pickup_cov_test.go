package core_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// The pickup list (TDP-1047): the consistency checks of a pickup authorization,
// the upgrade of the legacy rules and the release to an approved person.

type pickupWorld struct {
	*hhWorld
	event   *core.Record
	other   *core.Record // an org that is not the household's
	session string
}

func newPickupWorld(t *testing.T) *pickupWorld {
	t.Helper()

	t.Setenv(core.CheckinKeyEnv, "unit-test-checkin-key-0123456789")

	w := &pickupWorld{hhWorld: newHHWorld(t)}
	app := w.f.app

	w.other = w.f.org(t, "elsewhere", "")

	if _, err := core.CreateCheckinTemplates(app, w.ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := core.EnsureCheckinTags(app, w.ctx, w.P); err != nil {
		t.Fatal(err)
	}

	evCol := mustCol(t, app, core.CheckinEventsCollection)
	w.event = core.NewRecord(evCol)
	w.event.Set("org", w.P.Id)
	w.event.Set("name", "Sunday 10:00")
	w.event.Set("status", "open")
	w.event.Set("starts", time.Now().Add(-time.Hour))
	w.event.Set("ends", time.Now().Add(3*time.Hour))
	mustSave(t, app, w.event)

	res, err := core.CheckIn(app, w.ctx, core.CheckinInput{
		Event: w.event, Household: w.h1.Id, Children: []string{w.kid1.Id},
		Guardian: w.users["mix"], Actor: core.CheckinActor{User: w.users["mix"]},
	})
	if err != nil {
		t.Fatal(err)
	}

	w.session = res.Labels[0].Session

	return w
}

func (w *pickupWorld) pickup(fields map[string]any) (*core.Record, error) {
	r := core.NewRecord(mustColNoT(w.f.app, core.PickupAuthCollection))
	r.Set("household", w.h1.Id)
	r.Set("child", w.kid1.Id)
	r.Set("name", "Aunt May")
	r.Set("status", "active")

	for k, v := range fields {
		r.Set(k, v)
	}

	return r, w.f.app.Save(r)
}

func mustColNoT(app core.App, name string) *core.Collection {
	c, err := app.FindCollectionByNameOrId(name)
	if err != nil {
		panic(err)
	}

	return c
}

func wantValidationOn(t *testing.T, err error, field, msg string) {
	t.Helper()

	if err == nil || !strings.Contains(err.Error(), field) {
		t.Fatalf("%s: want a validation error on %q, got %v", msg, field, err)
	}
}

func TestPickupAuthValidation(t *testing.T) {
	w := newPickupWorld(t)

	// a guardian approves: the org is copied from the household
	ok, err := w.pickup(map[string]any{"approvedBy": w.mixM.Id})
	if err != nil {
		t.Fatal(err)
	}

	if ok.GetString("org") != w.P.Id {
		t.Fatalf("the org must be the household's, got %q", ok.GetString("org"))
	}

	_, err = w.pickup(map[string]any{"household": "nosuchhousehold"})
	wantValidationOn(t, err, "household", "unknown household")

	_, err = w.pickup(map[string]any{"child": w.yanM.Id})
	wantValidationOn(t, err, "child", "an adult is not a child")

	_, err = w.pickup(map[string]any{"child": w.kid2.Id})
	wantValidationOn(t, err, "child", "a child of another household")

	// the approver must be a guardian of the household
	_, err = w.pickup(map[string]any{"approvedBy": w.kid1.Id})
	wantValidationOn(t, err, "approvedBy", "a child approving")

	_, err = w.pickup(map[string]any{"approvedBy": w.yanM.Id})
	wantValidationOn(t, err, "approvedBy", "a non-guardian adult approving")

	_, err = w.pickup(map[string]any{"approvedBy": w.qedM.Id})
	wantValidationOn(t, err, "approvedBy", "a guardian of another household approving")

	_, err = w.pickup(map[string]any{"approvedBy": "nosuchmember0000"})
	wantValidationOn(t, err, "approvedBy", "an unknown approver")

	// a submitted org that is not the household's is refused, not rewritten
	_, err = w.pickup(map[string]any{"org": w.other.Id})
	wantValidationOn(t, err, "org", "a foreign org")

	// household and child never move
	ok.Set("child", w.kid2.Id)
	wantValidationOn(t, w.f.app.Save(ok), "child", "moving the child")

	ok2, _ := w.f.app.FindRecordById(core.PickupAuthCollection, ok.Id)
	ok2.Set("household", w.h2.Id)
	wantValidationOn(t, w.f.app.Save(ok2), "child", "moving the household")

	rows, _ := w.f.app.FindAllRecords(core.PickupAuthCollection)
	if len(rows) != 1 {
		t.Fatalf("the refusals left %d rows, want 1", len(rows))
	}
}

func TestReleaseToApprovedPickupPerson(t *testing.T) {
	w := newPickupWorld(t)
	app := w.f.app
	yan := w.users["yan"]

	release := func() (*core.Record, error) {
		return core.ReleaseSession(app, w.ctx, core.ReleaseInput{
			SessionId: w.session, Assertion: true, Actor: core.CheckinActor{User: yan},
		})
	}

	denied := func(msg string) {
		t.Helper()

		if _, err := release(); !errors.Is(err, core.ErrCheckinDenied) {
			t.Fatalf("%s: want ErrCheckinDenied, got %v", msg, err)
		}
	}

	// an adult of the household who is no guardian and not on the list
	denied("not authorized")

	// an authorization that ran out
	expired, err := w.pickup(map[string]any{"user": yan.Id, "validUntil": time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}

	denied("expired authorization")

	// an authorization that was withdrawn
	expired, _ = app.FindRecordById(core.PickupAuthCollection, expired.Id)
	expired.Set("validUntil", time.Now().Add(time.Hour))
	expired.Set("status", "revoked")
	mustSave(t, app, expired)

	denied("revoked authorization")

	// an authorization whose org is not the session's org counts for nothing
	expired, _ = app.FindRecordById(core.PickupAuthCollection, expired.Id)
	expired.Set("status", "active")
	mustSave(t, app, expired)

	if _, err := app.DB().NewQuery("UPDATE {{" + core.PickupAuthCollection + "}} SET [[org]] = {:o} WHERE [[id]] = {:id}").
		Bind(map[string]any{"o": w.other.Id, "id": expired.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	denied("authorization of another org")

	if _, err := app.DB().NewQuery("UPDATE {{" + core.PickupAuthCollection + "}} SET [[org]] = {:o} WHERE [[id]] = {:id}").
		Bind(map[string]any{"o": w.P.Id, "id": expired.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	// without the fresh passkey step-up nothing is released either
	if _, err := core.ReleaseSession(app, w.ctx, core.ReleaseInput{SessionId: w.session, Actor: core.CheckinActor{User: yan}}); !errors.Is(err, core.ErrCheckinDenied) {
		t.Fatalf("no assertion: %v", err)
	}

	// finally the valid one
	got, err := release()
	if err != nil {
		t.Fatal(err)
	}

	if got.GetString("state") != core.CheckinStateOut || got.GetString("releasedTo") != "Aunt May" || got.GetString("releasedBy") != yan.Id {
		t.Fatalf("release: state=%s to=%s by=%s", got.GetString("state"), got.GetString("releasedTo"), got.GetString("releasedBy"))
	}
}

func TestUpgradePickupAuthRulesCore(t *testing.T) {
	w := newPickupWorld(t)
	app := w.f.app

	col := mustCol(t, app, core.PickupAuthCollection)
	for name, r := range map[string]*string{"create": col.CreateRule, "update": col.UpdateRule, "delete": col.DeleteRule} {
		if r == nil || !strings.Contains(*r, "household.org._orgMembers_via_org") {
			t.Fatalf("%s rule does not judge the household's org: %v", name, r)
		}
	}

	// nothing to rewrite on a current install
	if n, err := core.UpgradePickupAuthRules(app); err != nil || n != 0 {
		t.Fatalf("current rules: %d %v", n, err)
	}

	legacy := strings.ReplaceAll(*col.CreateRule, "household.org", "org")
	hand := `@request.auth.id != "" && 1 = 1`

	col.CreateRule, col.UpdateRule, col.DeleteRule = types.Pointer(legacy), types.Pointer(legacy), types.Pointer(hand)
	if err := app.SaveNoValidate(col); err != nil {
		t.Fatal(err)
	}

	n, err := core.UpgradePickupAuthRules(app)
	if err != nil || n != 2 {
		t.Fatalf("want two rules rewritten, got %d %v", n, err)
	}

	col = mustCol(t, app, core.PickupAuthCollection)
	if !strings.Contains(*col.CreateRule, "household.org._orgMembers_via_org") || !strings.Contains(*col.UpdateRule, "household.org._orgMembers_via_org") {
		t.Fatal("the legacy rules were not upgraded")
	}

	if *col.DeleteRule != hand {
		t.Fatal("a hand-edited rule must be left alone")
	}

	// a nil rule (locked to superusers) is left alone too
	col.DeleteRule = nil
	if err := app.SaveNoValidate(col); err != nil {
		t.Fatal(err)
	}

	if n, err := core.UpgradePickupAuthRules(app); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}

	// without the pickup collection there is nothing to do
	if _, err := app.DB().NewQuery("UPDATE {{_collections}} SET [[name]] = [[name]] || '_gone' WHERE [[name]] = {:n}").
		Bind(map[string]any{"n": core.PickupAuthCollection}).Execute(); err != nil {
		t.Fatal(err)
	}

	if err := app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	if n, err := core.UpgradePickupAuthRules(app); err != nil || n != 0 {
		t.Fatalf("no collection: %d %v", n, err)
	}

}

// A guardian of the household is released the child by the same passkey path,
// and the child is recorded as handed to the guardian's member row.
func TestReleaseToGuardianByPasskey(t *testing.T) {
	w := newPickupWorld(t)

	got, err := core.ReleaseSession(w.f.app, w.ctx, core.ReleaseInput{
		SessionId: w.session, Assertion: true, Actor: core.CheckinActor{User: w.users["ned"]},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got.GetString("state") != core.CheckinStateOut || got.GetString("releasedTo") != w.nedM.Id || got.GetString("method") != core.CheckinMethodPasskey {
		t.Fatalf("release: state=%s to=%s method=%s", got.GetString("state"), got.GetString("releasedTo"), got.GetString("method"))
	}

	// the guardian of another household gets nothing, and the session is closed for a second try
	if _, err := core.ReleaseSession(w.f.app, w.ctx, core.ReleaseInput{
		SessionId: w.session, Assertion: true, Actor: core.CheckinActor{User: w.users["qed"]},
	}); !errors.Is(err, core.ErrCheckinDenied) {
		t.Fatalf("a second release: %v", err)
	}
}
