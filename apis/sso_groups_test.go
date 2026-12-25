package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/sso/samltest"
	"github.com/doodlemania2/claviger/tools/types"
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

// ---- bounded overage (review) -------------------------------------------------

func (e *ssoEnv) memberOf(org, email string) *core.Record {
	e.t.Helper()

	u, err := e.app.FindAuthRecordByEmail("users", email)
	orgMust(e.t, err)
	m, err := core.FindOrgMember(e.app, org, u.Id)
	orgMust(e.t, err)

	return m
}

// setMember writes fields of a membership past the hooks.
func (e *ssoEnv) setMember(m *core.Record, data map[string]any) {
	e.t.Helper()

	m.Load(data)
	orgMust(e.t, e.app.UnsafeWithoutHooks().SaveNoValidate(m))
}

// runDaily runs the daily single sign-on job as the scheduler does.
func (e *ssoEnv) runDaily() {
	e.t.Helper()

	for _, j := range e.app.Cron().Jobs() {
		if j.Id() == sso.DomainRecheckCronID {
			j.Run()

			return
		}
	}

	e.t.Fatal("the daily job is not registered")
}

func daysAgo(n int) types.DateTime { return types.NowDateTime().AddDate(0, 0, -n) }

func TestSSOGroupOverageIsBounded(t *testing.T) {
	overage := map[string]any{"_claim_names": map[string]any{"groups": "src1"}}
	ann := "ann@" + ssoDomain

	setup := func(t *testing.T) (*ssoEnv, string, func(map[string]any)) {
		env := newSSOEnv(t)
		connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true, DefaultRole: "viewer",
			RoleMapping: map[string]string{"admins": "admin"}})
		login := func(extra map[string]any) {
			t.Helper()

			if back := env.signIn(env.browser(), connID, idClaims("ann", ann, true, extra)); back.Query().Get("sso_code") == "" {
				t.Fatalf("expected a sign-in: %s", back)
			}
		}
		login(map[string]any{"groups": []string{"admins"}})

		return env, connID, login
	}

	t.Run("a sign-in after the limit drops the role, and the groups bring it back", func(t *testing.T) {
		env, connID, login := setup(t)

		login(overage)

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "admin" {
			t.Fatalf("within the limit the role stays: %s", got)
		}

		view := env.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/connections/"+connID, "").Body.String()
		if !strings.Contains(view, "groups_overage") || !strings.Contains(view, ann) {
			t.Fatalf("the notice names the person: %s", view)
		}

		env.setMember(env.memberOf(orgP1, ann), map[string]any{"ssoGroupsAt": daysAgo(4)})
		login(overage)

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "viewer" {
			t.Fatalf("after the limit the role is the default one: %s", got)
		}

		view = env.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/connections/"+connID, "").Body.String()
		if !strings.Contains(view, "groups_overage_demoted") || !strings.Contains(view, ann+" (was admin)") ||
			!strings.Contains(view, "groups assigned to the application") {
			t.Fatalf("a notice says who lost which role, and what to do: %s", view)
		}

		login(map[string]any{"groups": []string{"admins"}})

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "admin" {
			t.Fatalf("listed groups are followed again: %s", got)
		}

		if view := env.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/connections/"+connID, "").Body.String(); strings.Contains(view, ann) {
			t.Fatalf("the notice ends with the overage: %s", view)
		}
	})

	t.Run("without another sign-in the daily job drops it", func(t *testing.T) {
		env, _, login := setup(t)

		login(overage)
		env.runDaily()

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "admin" {
			t.Fatalf("too early: %s", got)
		}

		env.setMember(env.memberOf(orgP1, ann), map[string]any{"ssoGroupsAt": daysAgo(4)})
		env.runDaily()

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "viewer" {
			t.Fatalf("a live session must not keep the role: %s", got)
		}
	})

	t.Run("somebody whose groups are known is left alone, however long ago", func(t *testing.T) {
		env, _, _ := setup(t)
		env.setMember(env.memberOf(orgP1, ann), map[string]any{"ssoGroupsAt": daysAgo(400)})
		env.runDaily()

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "admin" {
			t.Fatalf("got %s", got)
		}
	})

	t.Run("an owner stays owner", func(t *testing.T) {
		env, _, login := setup(t)
		env.setMember(env.memberOf(orgP1, ann), map[string]any{"role": "owner", "ssoGroupsAt": daysAgo(9)})
		login(overage)
		env.runDaily()

		if got := env.memberOf(orgP1, ann).GetString("role"); got != "owner" {
			t.Fatalf("got %s", got)
		}
	})
}

func TestSSOFirstSignInUnderOverageGetsTheLowestRole(t *testing.T) {
	env := newSSOEnv(t)
	connID, _ := env.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true, DefaultRole: "member",
		RoleMapping: map[string]string{"admins": "admin", "guests": "viewer"}})

	env.signIn(env.browser(), connID, idClaims("gus", "gus@"+ssoDomain, true, map[string]any{"_claim_names": map[string]any{"groups": "src1"}}))

	if got := env.memberOf(orgP1, "gus@"+ssoDomain).GetString("role"); got != "viewer" {
		t.Fatalf("the groups might have said viewer: %s", got)
	}
}

func TestSAMLGroupOverageEndToEnd(t *testing.T) {
	env := newSAMLEnv(t)
	connID := env.setupSAML(samlSetup{Enabled: true, Authoritative: true, Roles: map[string]string{"eng": "admin"}})

	login := func(attrs map[string][]string) {
		t.Helper()

		b := env.browser()
		req, _ := env.start(b, connID)

		if back := env.acs(b, req.RelayState, env.saml.Response(t, req, samltest.Options{Email: "sam@" + ssoDomain, Attrs: attrs})); back.Query().Get("sso_code") == "" {
			t.Fatalf("expected a sign-in: %s", back)
		}
	}
	role := func() string { return env.memberOf(orgP1, "sam@"+ssoDomain).GetString("role") }

	login(map[string][]string{"groups": {"eng"}})
	login(map[string][]string{"http://schemas.microsoft.com/claims/groups.link": {"https://graph.example.test/x"}})

	if got := role(); got != "admin" {
		t.Fatalf("overage must not demote: %s", got)
	}

	login(nil)

	if got := role(); got == "admin" {
		t.Fatal("no groups at all does")
	}
}
