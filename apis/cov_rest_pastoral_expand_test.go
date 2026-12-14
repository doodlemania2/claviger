package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// When the read entry of a sealed note cannot be written, the expansion stops:
// the note is not handed over unlogged.
func TestPastoralExpandStopsWhenTheReadCannotBeLogged(t *testing.T) {
	env := newPastoralEnv(t)

	tests.SkipOnPostgres(t, "injects a write failure with a SQLite trigger (no Postgres equivalent)")

	if _, err := env.app.DB().NewQuery("CREATE TRIGGER cov_block_audit BEFORE INSERT ON {{" + core.CollectionNameAuditLog + "}} " +
		"BEGIN SELECT RAISE(ABORT, 'audit blocked'); END").Execute(); err != nil {
		t.Fatal(err)
	}

	status, body := env.do(http.MethodGet, "/api/collections/_orgs/records/"+orgP1+"?expand=pastoral_notes_via_org", nil, auditSuperuserToken)
	if status == http.StatusOK && strings.Contains(covFlatten(body), "secret sealed") {
		t.Fatalf("the sealed note was served although its read could not be logged: %d %v", status, body)
	}
}
