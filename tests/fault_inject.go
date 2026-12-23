package tests

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/dialect"
)

var faultNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// BlockWrites makes every statement of the given kind on a table fail, on either engine, so a
// test can prove that a storage failure is returned and rolled back instead of swallowed.
//
// event is INSERT, UPDATE or DELETE. ofColumn (UPDATE only, may be empty) limits it to updates
// that touch that column. name is the trigger's name: lower case letters, digits and
// underscores, unique per test. The returned function removes the trigger again.
//
// SQLite takes a trigger that raises ABORT. PostgreSQL has no inline trigger body, so a
// plpgsql function carries the failure. MySQL has no "UPDATE OF column", its trigger
// compares the old and the new value of the column. Test databases are private clones, so neither
// outlives the test.
func BlockWrites(t testing.TB, app core.App, name, table, event, ofColumn string) (release func()) {
	t.Helper()

	if !faultNameRe.MatchString(name) {
		t.Fatalf("BlockWrites: bad trigger name %q", name)
	}

	switch event {
	case "INSERT", "UPDATE", "DELETE":
	default:
		t.Fatalf("BlockWrites: bad event %q", event)
	}

	if ofColumn != "" && event != "UPDATE" {
		t.Fatalf("BlockWrites: a column only applies to UPDATE")
	}

	exec := func(q string) {
		t.Helper()

		if _, err := app.DB().NewQuery(q).Execute(); err != nil {
			t.Fatalf("BlockWrites: %v\n%s", err, q)
		}
	}

	if core.DialectOf(app).Name() == dialect.MySQLName {
		fail := "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'write blocked by a test'"
		if ofColumn != "" {
			fail = fmt.Sprintf("IF NOT (NEW.`%s` <=> OLD.`%s`) THEN %s; END IF", ofColumn, ofColumn, fail)
		}
		exec(fmt.Sprintf("CREATE TRIGGER `%s` BEFORE %s ON {{%s}} FOR EACH ROW %s", name, event, table, fail))

		return func() {
			t.Helper()
			exec(fmt.Sprintf("DROP TRIGGER `%s`", name))
		}
	}

	of := ""

	if IsPostgres() {
		if ofColumn != "" {
			of = ` OF "` + ofColumn + `"`
		}

		exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'write blocked by a test'; END $$`, name))
		exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s%s ON {{%s}} FOR EACH ROW EXECUTE FUNCTION %s()`, name, event, of, table, name))

		return func() {
			t.Helper()
			exec(fmt.Sprintf(`DROP TRIGGER %s ON {{%s}}`, name, table))
		}
	}

	if ofColumn != "" {
		of = " OF " + ofColumn
	}

	exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s%s ON {{%s}} BEGIN SELECT RAISE(ABORT, 'write blocked by a test'); END`, name, event, of, table))

	return func() {
		t.Helper()
		exec(fmt.Sprintf(`DROP TRIGGER %s`, name))
	}
}
