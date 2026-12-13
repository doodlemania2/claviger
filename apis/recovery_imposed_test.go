package apis_test

import (
	"context"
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

// Security review 1: an owner or admin who mints a SCIM token links a verified
// account without its consent (source scim, scimCreated false). That is the
// same imposition as a manual add and gets the same delay.
func TestRecoveryRefusesScimLinkedMembership(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	org, err := env.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(t, err)

	member, _, err := core.SCIMCreateUser(env.app, context.Background(), org, core.SCIMUserAttrs{UserName: strPtr("erin@orgs.test")})
	orgMust(t, err)

	if member.GetString("source") != core.OrgSourceSCIM || member.GetBool("scimCreated") {
		t.Fatalf("fixture: expected a linked scim membership, got %q created=%v", member.GetString("source"), member.GetBool("scimCreated"))
	}

	status, body := env.issue(env.fresh("bob"), "erin", "known_by_sight", nil)
	if status != http.StatusNotFound || body["message"] != "Member not found." {
		t.Fatalf("expected 404 Member not found for a SCIM-linked member, got %d %v", status, body)
	}

	old := types.NowDateTime().Add(-(core.RecoveryManualMembershipMinAge + time.Hour))
	if _, err := env.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"created": old.String()}, dbx.HashExp{"id": member.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if status, body = env.issue(env.fresh("bob"), "erin", "known_by_sight", nil); status != http.StatusCreated {
		t.Fatalf("an aged linked membership should qualify: %d %v", status, body)
	}
}

// A SCIM membership that created the account itself is not delayed as a target.
func TestRecoveryAllowsScimCreatedMembership(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	org, err := env.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(t, err)

	_, user, err := core.SCIMCreateUser(env.app, context.Background(), org, core.SCIMUserAttrs{UserName: strPtr("newhire@orgs.test")})
	orgMust(t, err)

	if status, body := env.issue(env.fresh("bob"), "newhire", "known_by_sight", map[string]any{"user": user.Id}); status != http.StatusCreated {
		t.Fatalf("a SCIM-created member should qualify: %d %v", status, body)
	}
}

// A freshly added admin cannot be the second person for an elevated target,
// whatever the source of the membership (manual add, invitation, SCIM link).
func TestRecoveryFreshAdminCannotConfirm(t *testing.T) {
	t.Parallel()

	for _, source := range []string{core.OrgSourceManual, core.OrgSourceInvitation, core.OrgSourceSCIM} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()

			env := newRecoveryEnv(t)

			status, body := env.do(http.MethodPost, "/api/orgs/"+orgP1+"/members", map[string]any{"user": "erin@orgs.test", "role": "admin"}, env.plain("bob"))
			if status != http.StatusOK {
				t.Fatalf("add: %d %v", status, body)
			}

			m, err := core.FindOrgMember(env.app, orgP1, orgUserID("erin"))
			orgMust(t, err)

			if _, err := env.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"source": source}, dbx.HashExp{"id": m.Id}).Execute(); err != nil {
				t.Fatal(err)
			}

			status, body = env.issue(env.fresh("carol"), "alice", "id_checked", nil)
			if status != http.StatusCreated || body["pending"] != true {
				t.Fatalf("issue: %d %v", status, body)
			}

			confirmURL := "/api/orgs/" + orgP1 + "/recovery/" + body["id"].(string) + "/confirm"

			if status, body = env.do(http.MethodPost, confirmURL, nil, env.fresh("erin")); status != http.StatusForbidden {
				t.Fatalf("a just-added %s admin confirmed: %d %v", source, status, body)
			}

			old := types.NowDateTime().Add(-(core.RecoveryManualMembershipMinAge + time.Hour))
			if _, err := env.app.DB().Update(core.CollectionNameOrgMembers, dbx.Params{"created": old.String()}, dbx.HashExp{"id": m.Id}).Execute(); err != nil {
				t.Fatal(err)
			}

			if status, body = env.do(http.MethodPost, confirmURL, nil, env.fresh("erin")); status != http.StatusOK {
				t.Fatalf("an aged %s admin should confirm: %d %v", source, status, body)
			}
		})
	}
}

func strPtr(s string) *string { return &s }
