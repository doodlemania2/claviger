package apis_test

// Fork-local addition (issue #106). TestSQLRun is written for the SQLite driver
// (its error texts and its affected rows of a DDL statement); this is the part
// that must hold on every engine of the test apps.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/tests"
)

// A script whose last statement is wrong fails, and leaves nothing behind.
// (sqld reported success for one that it could not parse, and kept the rest.)
func TestSQLRunScriptFailsAsAWhole(t *testing.T) {
	t.Parallel()

	countChanged := func(t testing.TB, app *tests.TestApp) int {
		var n int
		if err := app.DB().NewQuery("SELECT count(*) FROM demo2 WHERE title = 'by_script'").Row(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	run := func(name, query string, status int, changed bool) {
		(&tests.ApiScenario{
			Name:            name,
			Method:          http.MethodPost,
			URL:             "/api/sql",
			Body:            strings.NewReader(`{"query":"` + query + `"}`),
			Headers:         map[string]string{"Authorization": testSuperuserToken},
			ExpectedStatus:  status,
			ExpectedContent: []string{`{`},
			ExpectedEvents:  map[string]int{"*": 0},
			AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
				if n := countChanged(t, app); (n > 0) != changed {
					t.Fatalf("%d rows changed, expected a change: %v", n, changed)
				}
			},
		}).Test(t)
	}

	const update = "UPDATE demo2 SET title = 'by_script' WHERE id = 'llvuca81nly1qls'"

	run("valid script", update+"; UPDATE demo2 SET active = active", http.StatusOK, true)
	run("syntax error at the end", update+"; invalid", http.StatusBadRequest, false)
	run("failing statement at the end", update+"; UPDATE missing_table SET title = 'x'", http.StatusBadRequest, false)
}
