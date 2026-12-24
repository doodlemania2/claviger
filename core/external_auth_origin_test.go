package core_test

import (
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: where a provider link says it comes from.

func originLink(app core.App, record, provider, id string) *core.ExternalAuth {
	l := core.NewExternalAuth(app)
	l.SetCollectionRef("_pb_users_auth_")
	l.SetRecordRef(record)
	l.SetProvider(provider)
	l.SetProviderId(id)

	return l
}

func TestSetExternalAuthOrigin(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	long := types.NowDateTime().Add(-90 * 24 * time.Hour)
	old := func(record, provider, id string) *core.ExternalAuth {
		l := originLink(app, record, provider, id)
		l.SetRaw(core.ExternalAuthOriginField, core.ExternalAuthOriginExisting)
		l.SetRaw("created", long)

		return l
	}

	for name, c := range map[string]struct {
		replaced *core.ExternalAuth
		created  bool
		want     string
		keepsAge bool
	}{
		"the sign-in made the account":     {created: true, want: core.ExternalAuthOriginSignUp},
		"connected later":                  {},
		"the same identity linked anew":    {replaced: old("r1", "apple", "sub-1"), want: core.ExternalAuthOriginExisting, keepsAge: true},
		"another identity of the provider": {replaced: old("r1", "apple", "sub-2")},
		"another provider":                 {replaced: old("r1", "google", "sub-1")},
		"another account":                  {replaced: old("r2", "apple", "sub-1")},
	} {
		link := originLink(app, "r1", "apple", "sub-1")
		core.SetExternalAuthOrigin(link, c.replaced, c.created)

		if link.Origin() != c.want || link.Created().Equal(long) != c.keepsAge {
			t.Errorf("%s: origin %q, created %s", name, link.Origin(), link.Created())
		}
	}
}

// Whoever can write links over the records API, a superuser too, cannot say
// that one made the account.
func TestExternalAuthOriginIsOutOfReachOfTheRecordsAPI(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	event := func(rec *core.Record) *core.RecordRequestEvent {
		e := &core.RecordRequestEvent{RequestEvent: &core.RequestEvent{App: app}, Record: rec}
		e.Collection = rec.Collection()

		return e
	}
	save := func(e *core.RecordRequestEvent) error { return app.SaveNoValidate(e.Record) }

	link := originLink(app, "r1", "apple", "sub-1")
	link.SetRaw(core.ExternalAuthOriginField, core.ExternalAuthOriginSignUp)

	if err := app.OnRecordCreateRequest().Trigger(event(link.Record), save); err != nil {
		t.Fatal(err)
	}

	origin := func() string {
		r, err := app.FindRecordById(core.CollectionNameExternalAuths, link.Id)
		if err != nil {
			t.Fatal(err)
		}

		return r.GetString(core.ExternalAuthOriginField)
	}

	if got := origin(); got != "" {
		t.Fatalf("created with the origin %q", got)
	}

	// neither set nor cleared by an update
	for _, c := range [][2]string{{"", core.ExternalAuthOriginSignUp}, {core.ExternalAuthOriginExisting, ""}} {
		r, _ := app.FindRecordById(core.CollectionNameExternalAuths, link.Id)
		r.Set(core.ExternalAuthOriginField, c[0])

		if err := app.SaveNoValidate(r); err != nil {
			t.Fatal(err)
		}

		r, _ = app.FindRecordById(core.CollectionNameExternalAuths, link.Id)
		r.Set(core.ExternalAuthOriginField, c[1])

		if err := app.OnRecordUpdateRequest().Trigger(event(r), save); err != nil {
			t.Fatal(err)
		}

		if got := origin(); got != c[0] {
			t.Fatalf("an update changed the origin %q to %q", c[0], got)
		}
	}
}
