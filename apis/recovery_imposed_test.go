package apis_test

import (
	"net/http"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Security audit H1: an admin must not be able to make a stranger "their"
// member and then vouch for them in the same breath.
func TestRecoveryRefusesFreshlyImposedManualMembership(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	// bob (admin of P1) adds erin (member of P2 only) through the members route
	status, body := env.do(http.MethodPost, "/api/orgs/"+orgP1+"/members", map[string]any{"user": "erin@orgs.test"}, env.plain("bob"))
	if status != http.StatusOK {
		t.Fatalf("add: %d %v", status, body)
	}

	// (1) the freshly imposed membership gives no standing to recover erin
	status, body = env.issue(env.fresh("bob"), "erin", "known_by_sight", nil)
	if status != http.StatusNotFound || body["message"] != "Member not found." {
		t.Fatalf("expected 404 Member not found for a just-added member, got %d %v", status, body)
	}

	if n, _ := env.app.CountRecords(core.CollectionNameRecoveryCodes); n != 0 {
		t.Fatalf("a refused request left %d rows", n)
	}

	// (2) after the minimum age the same request works
	m, err := core.FindOrgMember(env.app, orgP1, orgUserID("erin"))
	orgMust(t, err)

	old := types.NowDateTime().Add(-(core.RecoveryManualMembershipMinAge + time.Hour))
	if _, err := env.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"created": old.String()}, dbx.HashExp{"id": m.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if status, body = env.issue(env.fresh("bob"), "erin", "known_by_sight", nil); status != http.StatusCreated {
		t.Fatalf("an aged membership should qualify: %d %v", status, body)
	}
}

// A freshly added manual admin cannot be the second person for an elevated
// target; an invitation-sourced one can.
func TestRecoveryFreshManualAdminCannotConfirm(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	status, body := env.do(http.MethodPost, "/api/orgs/"+orgP1+"/members", map[string]any{"user": "erin@orgs.test", "role": "admin"}, env.plain("bob"))
	if status != http.StatusOK {
		t.Fatalf("add: %d %v", status, body)
	}

	status, body = env.issue(env.fresh("carol"), "alice", "id_checked", nil)
	if status != http.StatusCreated || body["pending"] != true {
		t.Fatalf("issue: %d %v", status, body)
	}

	id := body["id"].(string)
	confirmURL := "/api/orgs/" + orgP1 + "/recovery/" + id + "/confirm"

	status, body = env.do(http.MethodPost, confirmURL, nil, env.fresh("erin"))
	if status != http.StatusForbidden {
		t.Fatalf("a just-added manual admin confirmed: %d %v", status, body)
	}

	m, err := core.FindOrgMember(env.app, orgP1, orgUserID("erin"))
	orgMust(t, err)

	if _, err := env.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"source": core.OrgSourceInvitation}, dbx.HashExp{"id": m.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if status, body = env.do(http.MethodPost, confirmURL, nil, env.fresh("erin")); status != http.StatusOK {
		t.Fatalf("an invited admin should confirm: %d %v", status, body)
	}
}
