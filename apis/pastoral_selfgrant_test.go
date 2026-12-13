package apis_test

import (
	"context"
	"net/http"
	"slices"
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

// Security review 3a: a SCIM group is named by the IdP, so one called
// "clergy" must not hand out the clergy tag (and with it the clergy notes).
func TestPastoralScimGroupNeverGrantsAPastoralTag(t *testing.T) {
	env := newPastoralEnv(t)

	org, err := env.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(t, err)

	bob, err := core.FindOrgMember(env.app, orgP1, orgUserID("bob"))
	orgMust(t, err)

	for _, name := range core.PastoralTags {
		name := name
		members := []string{orgUserID("bob")}

		if _, err := core.SCIMSaveGroup(env.app, context.Background(), org, nil, &name, nil, &members); err != nil {
			t.Fatalf("group %q: %v", name, err)
		}
	}

	bob, err = core.FindOrgMember(env.app, orgP1, orgUserID("bob"))
	orgMust(t, err)

	for _, tag := range core.OrgTagNames(env.app, bob) {
		if slices.Contains(core.PastoralTags, tag) {
			t.Fatalf("a SCIM group gave bob the pastoral tag %q", tag)
		}
	}

	if status, body := env.view("bob", "clergy"); status != http.StatusNotFound {
		t.Fatalf("bob reads the clergy note through a SCIM group: %d %v", status, body)
	}
}

// Security review 3b: only an owner (never the admin, never for themself) may
// grant a pastoral tag to somebody else, and breakglass only a superuser.
func TestPastoralTagGrantNeedsAnotherOwnerOrSuperuser(t *testing.T) {
	env := newPastoralEnv(t)

	other, err := core.FindOrgMember(env.app, orgP1, orgUserID("carol"))
	orgMust(t, err)

	otherURL := "/api/orgs/" + orgP1 + "/members/" + other.Id

	// an admin tagging ANOTHER account (so one person controls two) is refused
	// (carol already holds care-team and breakglass)
	for _, tag := range []string{core.PastoralTagClergy, core.PastoralTagModerator} {
		status, body := env.do(http.MethodPatch, otherURL, map[string]any{"tags": []string{core.PastoralTagCare, core.PastoralTagBreakGlass, tag}}, env.plain("bob"))
		if status != http.StatusForbidden {
			t.Fatalf("admin granting %q to another member: expected 403, got %d %v", tag, status, body)
		}
	}

	// an owner may not tag themself
	alice, err := core.FindOrgMember(env.app, orgP1, orgUserID("alice"))
	orgMust(t, err)

	for _, tag := range core.PastoralTags {
		status, body := env.do(http.MethodPatch, "/api/orgs/"+orgP1+"/members/"+alice.Id, map[string]any{"tags": []string{tag}}, env.plain("alice"))
		if status != http.StatusForbidden {
			t.Fatalf("owner self-granting %q: expected 403, got %d %v", tag, status, body)
		}
	}

	// an owner may grant clergy to another member (carol keeps what she has)
	status, body := env.do(http.MethodPatch, otherURL, map[string]any{"tags": []string{core.PastoralTagCare, core.PastoralTagBreakGlass, core.PastoralTagClergy}}, env.plain("alice"))
	if status != http.StatusOK {
		t.Fatalf("owner granting clergy to another member: %d %v", status, body)
	}

	// but not breakglass (dave holds only clergy)
	dave, err := core.FindOrgMember(env.app, orgP1, orgUserID("dave"))
	orgMust(t, err)

	daveURL := "/api/orgs/" + orgP1 + "/members/" + dave.Id
	withBreakglass := map[string]any{"tags": []string{core.PastoralTagClergy, core.PastoralTagBreakGlass}}

	if status, body = env.do(http.MethodPatch, daveURL, withBreakglass, env.plain("alice")); status != http.StatusForbidden {
		t.Fatalf("owner granting breakglass: expected 403, got %d %v", status, body)
	}

	// a superuser may grant breakglass
	if status, body = env.do(http.MethodPatch, daveURL, withBreakglass, auditSuperuserToken); status != http.StatusOK {
		t.Fatalf("superuser granting breakglass: %d %v", status, body)
	}
}

// Accepting an invitation adds its tags through the system actor, so an admin must not be
// able to put a pastoral tag on an invitation for a second account.
func TestPastoralTagCannotRideAnInvitationFromAnAdmin(t *testing.T) {
	env := newPastoralEnv(t)
	url := "/api/orgs/" + orgP1 + "/invitations"

	for _, tag := range core.PastoralTags {
		status, body := env.do(http.MethodPost, url, map[string]any{"email": "second-" + tag + "@x.test", "tags": []string{tag}}, env.plain("bob"))
		if status != http.StatusForbidden {
			t.Fatalf("admin inviting with %q: expected 403, got %d %v", tag, status, body)
		}
	}

	// an owner may invite with clergy, but not with breakglass
	if status, body := env.do(http.MethodPost, url, map[string]any{"email": "ok@x.test", "tags": []string{core.PastoralTagClergy}}, env.plain("alice")); status != http.StatusOK {
		t.Fatalf("owner inviting with clergy: %d %v", status, body)
	}

	if status, body := env.do(http.MethodPost, url, map[string]any{"email": "bg@x.test", "tags": []string{core.PastoralTagBreakGlass}}, env.plain("alice")); status != http.StatusForbidden {
		t.Fatalf("owner inviting with breakglass: expected 403, got %d %v", status, body)
	}
}
