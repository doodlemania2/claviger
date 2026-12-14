package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// A suspended member sees no org route but may still leave; nothing else.
func TestOrgSuspendedMemberLeave(t *testing.T) {
	t.Parallel()

	type rc struct {
		name, who, target string
		status            int
		before            func(t testing.TB, app *tests.TestApp)
	}

	blockDelete := func(t testing.TB, app *tests.TestApp) {
		tests.SkipOnPostgres(t, "injects a write failure with a SQLite trigger (no Postgres equivalent)")

		if _, err := app.DB().NewQuery("CREATE TRIGGER cov_block_leave BEFORE DELETE ON {{" + core.CollectionNameOrgMembers + "}} " +
			"BEGIN SELECT RAISE(ABORT, 'delete blocked'); END").Execute(); err != nil {
			t.Fatal(err)
		}
	}

	cases := []rc{
		{"a suspended member leaves", "sam", "sam", http.StatusNoContent, nil},
		{"the leave failure is reported, not swallowed", "sam", "sam", http.StatusBadRequest, blockDelete},
		{"a suspended member cannot remove another member", "sam", "carol", http.StatusNotFound, nil},
		{"a suspended member cannot touch a member of another org", "sam", "erin", http.StatusNotFound, nil},
		{"an unknown member id stays a 404", "sam", "=nosuchmember000", http.StatusNotFound, nil},
	}

	var out []orgCase

	for _, c := range cases {
		c := c
		out = append(out, orgCase{
			name: c.name, who: c.who, method: http.MethodDelete, status: c.status,
			url: memberURL(orgP1, c.target),
			factory: func(t testing.TB) *tests.TestApp {
				app := orgsFactory(t)
				if c.before != nil {
					c.before(t, app)
				}

				return app
			},
		})
	}

	out = append(out, orgCase{
		name: "an unknown org stays a 404", who: "sam", method: http.MethodDelete, status: http.StatusNotFound,
		url: "/api/orgs/orgnotexist00001/members/" + "mem" + "00000000000s", factory: orgsFactory,
	})

	runOrgCasesResolved(t, out)
}
