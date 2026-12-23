package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): a provider that withholds the groups must not take
// anybody's role away, nor give one.
func TestSSOGroupOverageKeepsRoles(t *testing.T) {
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true, DefaultRole: "viewer",
		RoleMapping: map[string]string{"admins": "admin", "staff": "member"}})

	role := func(email string) string {
		t.Helper()

		u, err := env.app.FindAuthRecordByEmail("users", email)
		orgMust(t, err)
		m, err := core.FindOrgMember(env.app, orgP1, u.Id)
		orgMust(t, err)

		return m.GetString("role")
	}
	login := func(sub string, extra map[string]any) {
		t.Helper()

		if back := env.signIn(env.browser(), connID, idClaims(sub, sub+"@"+ssoDomain, true, extra)); back.Query().Get("sso_code") == "" {
			t.Fatalf("expected a sign-in: %s", back)
		}
	}
	notices := func() string {
		return env.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/connections/"+connID, "").Body.String()
	}
	overage := map[string]any{"_claim_names": map[string]any{"groups": "src1"}}

	login("ann", map[string]any{"groups": []string{"admins"}})

	if role("ann@"+ssoDomain) != "admin" || strings.Contains(notices(), "groups_overage") {
		t.Fatal("the mapping should apply, without a notice")
	}

	login("ann", overage)

	if got := role("ann@" + ssoDomain); got != "admin" {
		t.Fatalf("overage must not demote: %s", got)
	}

	login("newbie", overage)

	if got := role("newbie@" + ssoDomain); got != "viewer" {
		t.Fatalf("a new person gets the default role: %s", got)
	}

	rows, err := env.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_groups_withheld'", "", 0, 0)
	if err != nil || len(rows) != 2 {
		t.Fatalf("each such sign-in is audited: %d %v", len(rows), err)
	}

	if !strings.Contains(notices(), "groups_overage") {
		t.Fatalf("the administrator must be told: %s", notices())
	}

	login("ann", map[string]any{}) // removed from the last group: the claim is absent

	if got := role("ann@" + ssoDomain); got != "viewer" {
		t.Fatalf("no groups is still no groups: %s", got)
	}
}

func TestSSOGoogleGroupMappingNotice(t *testing.T) {
	env := newSSOEnv(t)
	create := func(claim string) string {
		return env.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/connections", `{"name":"G `+claim+`","issuer":"https://accounts.google.com",
			"clientId":"a","clientSecret":"b","groupsClaim":"`+claim+`","roleMapping":{"x":"admin"}}`).Body.String()
	}

	if got := create("groups"); !strings.Contains(got, "groups_unsupported") {
		t.Fatalf("a mapping that cannot work is named when it is saved: %s", got)
	}

	if got := create("hd"); !strings.Contains(got, `"notices":[]`) {
		t.Fatalf("a mapping on hd is fine: %s", got)
	}
}
