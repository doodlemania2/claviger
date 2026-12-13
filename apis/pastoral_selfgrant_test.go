package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit M6: an owner or admin must not give their own membership the
// clergy, care-team or breakglass tag; that is what keeps "admin: no" true.
func TestPastoralAdminCannotTagThemselves(t *testing.T) {
	env := newPastoralEnv(t)

	m, err := core.FindOrgMember(env.app, orgP1, orgUserID("bob"))
	orgMust(t, err)

	url := "/api/orgs/" + orgP1 + "/members/" + m.Id

	for _, tag := range core.PastoralTags {
		status, body := env.do(http.MethodPatch, url, map[string]any{"tags": []string{tag}}, env.plain("bob"))
		if status != http.StatusForbidden {
			t.Fatalf("self-granting %q: expected 403, got %d %v", tag, status, body)
		}
	}

	// bob still reads only the congregation note
	status, body := env.do(http.MethodGet, "/api/collections/"+pastoralCol+"/records?perPage=50", nil, env.plain("bob"))
	if status != http.StatusOK || body["totalItems"] != float64(1) {
		t.Fatalf("an admin lists only the congregation note: %d %v", status, body)
	}

	// an ordinary tag on one's own row is still fine
	if status, body = env.do(http.MethodPatch, url, map[string]any{"tags": []string{"youth"}}, env.plain("bob")); status != http.StatusOK {
		t.Fatalf("an ordinary self tag: %d %v", status, body)
	}

	// the owner granting a pastoral tag to somebody else is the normal workflow
	m2, err := core.FindOrgMember(env.app, orgP1, orgUserID("carol"))
	orgMust(t, err)

	if status, body = env.do(http.MethodPatch, "/api/orgs/"+orgP1+"/members/"+m2.Id, map[string]any{"tags": []string{"care-team"}}, env.plain("alice")); status != http.StatusOK {
		t.Fatalf("granting care-team to another member: %d %v", status, body)
	}
}
