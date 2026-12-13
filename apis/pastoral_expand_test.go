package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit M9: a sealed note returned through ?expand= is read audited
// like one returned by its own view route.
func TestPastoralSealedNoteReadViaExpandIsAudited(t *testing.T) {
	env := newPastoralEnv(t)

	before := len(env.audit(core.AuditActionRead))

	status, body := env.do(http.MethodGet, "/api/collections/_orgs/records/"+orgP1+"?expand=pastoral_notes_via_org", nil, auditSuperuserToken)
	if status != http.StatusOK {
		t.Fatalf("expand: %d %v", status, body)
	}

	if !strings.Contains(toJSON(body), "secret sealed") {
		t.Skipf("the sealed note is not in the expand response, nothing to audit: %v", body)
	}

	reads := env.audit(core.AuditActionRead)
	if len(reads) != before+1 {
		t.Fatalf("expected one new sealed read entry for the expanded note, got %d", len(reads)-before)
	}

	meta := map[string]any{}
	_ = reads[len(reads)-1].UnmarshalJSONField("meta", &meta)

	if meta["superuser"] != true {
		t.Fatalf("read entry meta: %v", meta)
	}
}
