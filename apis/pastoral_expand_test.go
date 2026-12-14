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
		t.Fatalf("the sealed note is not in the expand response, so nothing proves the audit: %v", body)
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

	if reads[len(reads)-1].GetString("ip") == "" {
		t.Fatal("the expand read entry carries no client address")
	}
}

// Security review 7: a grantee who reads a sealed note through ?expand= leaves
// the read entry with the grant and the grant's readCount rises, as it does on
// the note's own view route.
func TestPastoralSealedNoteReadViaExpandCountsOnTheGrant(t *testing.T) {
	env := newPastoralEnv(t)

	status, body := env.request("frank", "sealed", goodReason, 24)
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("grant: %d %v", status, body)
	}

	grant, _ := body["id"].(string)
	if grant == "" {
		t.Fatalf("no grant id: %v", body)
	}

	// a second holder approves it (not the requester, and with a fresh passkey)
	if status, body = env.do(http.MethodPost, "/api/breakglass/"+grant+"/approve", nil, env.fresh("carol")); status != http.StatusOK {
		t.Fatalf("approve: %d %v", status, body)
	}

	before := len(env.audit(core.AuditActionRead))

	status, body = env.do(http.MethodGet, "/api/collections/_orgs/records/"+orgP1+"?expand=pastoral_notes_via_org", nil, env.plain("frank"))
	if status != http.StatusOK || !strings.Contains(toJSON(body), "secret sealed") {
		t.Fatalf("the grantee should get the sealed note through expand: %d %v", status, body)
	}

	reads := env.audit(core.AuditActionRead)
	if len(reads) != before+1 {
		t.Fatalf("expected one new read entry, got %d", len(reads)-before)
	}

	last := reads[len(reads)-1]

	var meta map[string]any
	_ = last.UnmarshalJSONField("meta", &meta)

	if meta["grantId"] != grant || last.GetString("actorId") != orgUserID("frank") || last.GetString("ip") == "" {
		t.Fatalf("read entry: %v actor %s ip %q", meta, last.GetString("actorId"), last.GetString("ip"))
	}

	g, err := env.app.FindRecordById(core.CollectionNameBreakGlass, grant)
	orgMust(t, err)

	if g.GetInt("readCount") != 1 {
		t.Fatalf("readCount = %d, want 1", g.GetInt("readCount"))
	}
}
