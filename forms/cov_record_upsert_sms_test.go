package forms_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/forms"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/router"
)

// TDP-1047 U6: a form submit on an account of a collection that signs in by
// text message re-reads the stored token key under the row lock.

func newStaleGuardApp(t *testing.T) (*tests.TestApp, *core.Collection, *core.Record) {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)

	col := core.NewAuthCollection("smsguard")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.TextField{Name: "nick", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.AddIndex("idx_smsguard_phone", true, "phone", "phone != ''")
	col.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(col)
	r.SetEmail("guard@example.com")
	r.SetPassword("1234567890")
	r.Set("phone", "+12125550150")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	loaded, err := app.FindRecordById(col, r.Id)
	if err != nil {
		t.Fatal(err)
	}

	return app, col, loaded
}

func TestRecordUpsertStaleGuardRefusesAChangedTokenKey(t *testing.T) {
	t.Parallel()

	app, col, loaded := newStaleGuardApp(t)

	form := forms.NewRecordUpsert(app, loaded)
	form.Load(map[string]any{"nick": "stale"})

	// the number's owner takes the account over while the form is open
	other, _ := app.FindRecordById(col, loaded.Id)
	other.RefreshTokenKey()
	if err := app.Save(other); err != nil {
		t.Fatal(err)
	}

	err := form.Submit()

	var apiErr *router.ApiError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		t.Fatalf("a stale submit: %v, want a 409", err)
	}

	fresh, _ := app.FindRecordById(col, loaded.Id)
	if fresh.GetString("nick") != "" || fresh.TokenKey() != other.TokenKey() {
		t.Fatal("the stale submit wrote over the takeover")
	}
}

func TestRecordUpsertStaleGuardAcceptsAnUnchangedAccount(t *testing.T) {
	t.Parallel()

	app, col, loaded := newStaleGuardApp(t)

	form := forms.NewRecordUpsert(app, loaded)
	form.Load(map[string]any{"nick": "fresh"})

	if err := form.Submit(); err != nil {
		t.Fatal(err)
	}

	if fresh, _ := app.FindRecordById(col, loaded.Id); fresh.GetString("nick") != "fresh" {
		t.Fatal("the submit was not stored")
	}
}

func TestRecordUpsertStaleGuardFailsWhenTheRowCannotBeLocked(t *testing.T) {
	t.Parallel()

	app, col, loaded := newStaleGuardApp(t)

	form := forms.NewRecordUpsert(app, loaded)
	form.Load(map[string]any{"nick": "blocked"})

	tests.BlockWrites(t, app, "cov_guard_lock", "smsguard", "UPDATE", "")

	if err := form.Submit(); err == nil {
		t.Fatal("a submit that could not take the row lock was stored")
	}

	if fresh, _ := app.FindRecordById(col, loaded.Id); fresh.GetString("nick") != "" {
		t.Fatal("the failed submit changed the record")
	}
}

func TestRecordUpsertStaleGuardFailsWhenTheAccountIsGone(t *testing.T) {
	t.Parallel()

	app, col, loaded := newStaleGuardApp(t)

	form := forms.NewRecordUpsert(app, loaded)
	form.Load(map[string]any{"nick": "gone"})

	// deleted behind the form: the lock write touches no row and the re-read finds none
	if _, err := app.DB().NewQuery("DELETE FROM {{smsguard}} WHERE [[id]] = {:id}").
		Bind(map[string]any{"id": loaded.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if err := form.Submit(); err == nil {
		t.Fatal("a submit on a deleted account succeeded")
	}

	if _, err := app.FindRecordById(col, loaded.Id); err == nil {
		t.Fatal("the deleted account came back")
	}
}
