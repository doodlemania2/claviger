package apis_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

// M5 (security audit 2026-12-13): the records-API owner rule of _consents and
// _consentEvents must match only rows whose subject is a user. A
// self-registered account may pick the id of a household member (a child
// without a login) and must not read that member's consent state and evidence.
func TestConsentRecordsAPISubjectTypeBound(t *testing.T) {
	hhKEK(t)

	// a token for a user whose id is the child's member id
	probe, err := tests.NewTestApp()
	orgMust(t, err)
	defer probe.Cleanup()

	probeUsers, err := probe.FindCollectionByNameOrId("users")
	orgMust(t, err)

	squatter := core.NewRecord(probeUsers)
	squatter.Id = hhKidA
	squatter.Set("tokenKey", orgTokenKey("squatter"))

	squatterToken, err := squatter.NewAuthToken()
	orgMust(t, err)

	seed := func(t testing.TB, app *tests.TestApp) {
		users, err := app.FindCollectionByNameOrId("users")
		orgMust(t, err)

		u := core.NewRecord(users)
		u.Id = hhKidA
		u.Set("email", "squatter@example.com")
		u.Set("tokenKey", orgTokenKey("squatter"))
		u.SetPassword("1234567890")
		orgMust(t, app.Save(u))

		for _, name := range []string{core.CollectionNameConsents, core.CollectionNameConsentEvents} {
			col, err := app.FindCollectionByNameOrId(name)
			orgMust(t, err)

			for _, row := range []struct{ subject, typ string }{{hhKidA, "member"}, {orgUserID("frank"), "user"}} {
				r := core.NewRecord(col)
				r.Set("subject", row.subject)
				r.Set("subjectType", row.typ)
				r.Set("purpose", "newsletter")
				r.Set("method", "web")

				if name == core.CollectionNameConsentEvents {
					r.Set("action", "grant")
				}

				orgMust(t, app.Save(r))
			}
		}
	}

	before := func(t testing.TB, app *tests.TestApp, _ *core.ServeEvent) { seed(t, app) }

	for _, name := range []string{core.CollectionNameConsents, core.CollectionNameConsentEvents} {
		url := "/api/collections/" + name + "/records"

		(&tests.ApiScenario{
			Name: name + ": a squatter with the id of a member reads nothing", Method: "GET", URL: url,
			Headers:        map[string]string{"Authorization": squatterToken},
			ExpectedStatus: 200, ExpectedContent: []string{`"totalItems":0`},
			TestAppFactory: consentFactory,
			BeforeTestFunc: before,
		}).Test(t)

		(&tests.ApiScenario{
			Name: name + ": a genuine user still reads the own rows", Method: "GET", URL: url,
			Headers:        orgAuth(t, "frank"),
			ExpectedStatus: 200, ExpectedContent: []string{`"totalItems":1`, `"subjectType":"user"`},
			NotExpectedContent: []string{`"subjectType":"member"`},
			TestAppFactory:     consentFactory,
			BeforeTestFunc:     before,
		}).Test(t)
	}
}

// An install that already ran the original consents migration holds the old rule;
// upgrading it must not trip the system-collection rule guard (it stopped the server).
func TestUpgradeConsentOwnRulesOnAnExistingInstall(t *testing.T) {
	app := ckFactory(t)
	defer app.Cleanup()

	const oldRule = `@request.auth.id != "" && subject = @request.auth.id`

	for _, name := range []string{core.CollectionNameConsents, core.CollectionNameConsentEvents} {
		col, err := app.FindCollectionByNameOrId(name)
		orgMust(t, err)

		col.ListRule, col.ViewRule = types.Pointer(oldRule), types.Pointer(oldRule)
		orgMust(t, app.SaveNoValidate(col))
	}

	n, err := core.UpgradeConsentOwnRules(app)
	orgMust(t, err)

	if n != 4 {
		t.Fatalf("expected four rules rewritten, got %d", n)
	}

	for _, name := range []string{core.CollectionNameConsents, core.CollectionNameConsentEvents} {
		col, err := app.FindCollectionByNameOrId(name)
		orgMust(t, err)

		if *col.ListRule != core.ConsentOwnRule || *col.ViewRule != core.ConsentOwnRule {
			t.Fatalf("%s rules were not upgraded", name)
		}
	}

	// idempotent
	if n, err := core.UpgradeConsentOwnRules(app); err != nil || n != 0 {
		t.Fatalf("second run changed %d rules (err %v)", n, err)
	}
}
