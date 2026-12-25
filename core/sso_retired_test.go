package core_test

import (
	"context"
	"slices"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Whose a deleted single sign-on connection was decides whether an account that
// is linked to it may be linked again by its address, so it has to be recorded,
// and never guessed.

func (f *orgFixture) ssoLink(t *testing.T, user *core.Record, connection string) {
	t.Helper()

	link := core.NewExternalAuth(f.app)
	link.Id = core.GenerateDefaultRandomId()
	link.SetCollectionRef(user.Collection().Id)
	link.SetRecordRef(user.Id)
	link.SetProvider("sso:" + connection)
	link.SetProviderId(core.GenerateDefaultRandomId())

	if err := f.app.UnsafeWithoutHooks().SaveNoValidate(link); err != nil {
		t.Fatal(err)
	}
}

func (f *orgFixture) ssoMember(t *testing.T, org, user *core.Record) {
	t.Helper()

	m := core.NewRecord(f.members)
	m.Id = core.GenerateDefaultRandomId()
	m.Load(map[string]any{"org": org.Id, "user": user.Id, "role": "member", "status": "active", "source": core.OrgSourceSSO})

	if err := f.app.UnsafeWithoutHooks().SaveNoValidate(m); err != nil {
		t.Fatal(err)
	}
}

func (f *orgFixture) retired(t *testing.T, org *core.Record) []string {
	t.Helper()

	fresh, err := f.app.FindRecordById(core.CollectionNameOrgs, org.Id)
	if err != nil {
		t.Fatal(err)
	}

	return core.RetiredSSOConnections(fresh)
}

// person is an account of no organization.
func (f *orgFixture) person(t *testing.T, email string) *core.Record {
	t.Helper()

	users, err := f.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	u.SetEmail(email)
	u.SetPassword("password123")
	mustSave(t, f.app, u)

	return u
}

func TestDeletedSSOConnectionIsRememberedByItsOrganization(t *testing.T) {
	f := newOrgFixture(t)

	col, err := f.app.FindCollectionByNameOrId(core.CollectionNameSSOConnections)
	if err != nil {
		t.Fatal(err)
	}

	drop := func() {
		t.Helper()

		r := core.NewRecord(col)
		r.Id = "retiredconn0001"
		r.Load(map[string]any{"org": f.org1.Id, "type": "oidc", "name": "x"})
		if err := f.app.UnsafeWithoutHooks().SaveNoValidate(r); err != nil {
			t.Fatal(err)
		}
		if err := f.app.Delete(r); err != nil {
			t.Fatal(err)
		}
	}

	drop()
	drop() // once is enough

	if got := f.retired(t, f.org1); !slices.Equal(got, []string{"retiredconn0001"}) {
		t.Fatalf("retired: %v", got)
	}

	if got := f.retired(t, f.org2); len(got) != 0 {
		t.Errorf("another organization: %v", got)
	}
}

func TestBackfillRetiredSSOConnectionsNamesAnOrganizationOnlyWhenItIsSure(t *testing.T) {
	const gone = "goneconnection1"

	ctx := core.WithAuditContext(context.Background(), core.AuditActor{Type: core.AuditActorTypeSystem}, "")

	for name, tc := range map[string]struct {
		setup      func(t *testing.T, f *orgFixture, a, b *core.Record)
		org1, org2 bool
	}{
		"the audit entry of the link answers": {setup: func(t *testing.T, f *orgFixture, a, b *core.Record) {
			f.ssoLink(t, a, gone)
			f.ssoMember(t, f.org1, a) // the audit entry wins over the membership
			if err := core.WriteSSOAudit(f.app, ctx, core.AuditActionSSOLink, "users", a.Id,
				map[string]any{"orgId": f.org2.Id, "connection": gone}); err != nil {
				t.Fatal(err)
			}
		}, org2: true},
		"a sole link and one organization": {setup: func(t *testing.T, f *orgFixture, a, b *core.Record) {
			f.ssoLink(t, a, gone)
			f.ssoMember(t, f.org1, a)
		}, org1: true},
		"two organizations": {setup: func(t *testing.T, f *orgFixture, a, b *core.Record) {
			f.ssoLink(t, a, gone)
			f.ssoLink(t, b, gone)
			f.ssoMember(t, f.org1, a)
			f.ssoMember(t, f.org2, b)
		}},
		"the person is linked to another connection too": {setup: func(t *testing.T, f *orgFixture, a, b *core.Record) {
			f.ssoLink(t, a, gone)
			f.ssoLink(t, a, "othergoneconn01")
			f.ssoMember(t, f.org1, a)
		}},
		"no single sign-on membership": {setup: func(t *testing.T, f *orgFixture, a, b *core.Record) { f.ssoLink(t, a, gone) }},
		"no links":                     {setup: func(*testing.T, *orgFixture, *core.Record, *core.Record) {}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOrgFixture(t)
			tc.setup(t, f, f.person(t, "a@example.org"), f.person(t, "b@example.org"))

			if err := core.BackfillRetiredSSOConnections(f.app); err != nil {
				t.Fatal(err)
			}

			if got := slices.Contains(f.retired(t, f.org1), gone); got != tc.org1 {
				t.Errorf("first organization: %v, want %v", got, tc.org1)
			}
			if got := slices.Contains(f.retired(t, f.org2), gone); got != tc.org2 {
				t.Errorf("second organization: %v, want %v", got, tc.org2)
			}
		})
	}
}
