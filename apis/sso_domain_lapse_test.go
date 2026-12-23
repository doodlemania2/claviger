package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): when a domain lapses, whoever registers it next
// must not get the first organization's people.

const annMail = "ann@" + ssoDomain

// lapsed lets the claim of P1 lapse after ann signed in through it.
func newLapsedEnv(t *testing.T, before func(e *recheckEnv)) *recheckEnv {
	t.Helper()

	e := newRecheckEnv(t)

	if back := e.signIn(e.browser(), e.claim().GetString("connection"), idClaims("ann", annMail, true, nil)); back.Query().Get("sso_code") == "" {
		t.Fatalf("expected a sign-in: %s", back)
	}

	if before != nil {
		before(e)
	}

	e.app.TestMailer.Reset()
	e.unpublish()
	e.days(31)

	if e.routed() {
		t.Fatal("the claim should have lapsed")
	}

	return e
}

// takeDomain verifies the domain for P2, as its new registrant.
func (e *recheckEnv) takeDomain() (connID string) {
	e.t.Helper()

	conn := e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/connections",
		`{"name":"P2","issuer":"`+e.idp.srv.URL+`","clientId":"`+ssoClientID+`","clientSecret":"`+ssoClientSecret+`","enabled":true,"jit":true}`), 200)
	connID, _ = conn["id"].(string)

	dom := e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/domains", `{"domain":"`+ssoDomain+`","connection":"`+connID+`"}`), 200)
	id, _ := dom["id"].(string)
	e.publishTXT(id, ssoDomain)

	if got := e.must(e.as("carol", http.MethodPost, "/api/orgs/"+orgP2+"/sso/domains/"+id+"/verify", ""), 200); got["verified"] != true {
		e.t.Fatalf("P2 should be able to verify: %v", got)
	}

	return connID
}

func TestSSOLapsedDomainDoesNotHandOverAccounts(t *testing.T) {
	e := newLapsedEnv(t, nil)

	if got := e.memberOf(orgP1, annMail).GetString("status"); got != "suspended" {
		t.Fatalf("the memberships that came through the domain are suspended: %s", got)
	}

	connID := e.takeDomain()

	back := e.signIn(e.browser(), connID, idClaims("not-ann", annMail, true, nil))
	if back.Query().Get("sso_code") != "" || back.Query().Get("sso_error") != "linked_elsewhere" {
		t.Fatalf("the new owner of the domain must not get the account: %s", back)
	}

	ann, err := e.app.FindAuthRecordByEmail("users", annMail)
	orgMust(t, err)

	if _, err := core.FindOrgMember(e.app, orgP2, ann.Id); err == nil {
		t.Fatal("no membership may be made")
	}

	// a person the first organization never had is no problem
	if back := e.signIn(e.browser(), connID, idClaims("new", "new@"+ssoDomain, true, nil)); back.Query().Get("sso_code") == "" {
		t.Fatalf("expected a sign-in: %s", back)
	}
}

func TestSSOReleasedDomainDoesNotHandOverAccounts(t *testing.T) {
	e := newRecheckEnv(t)
	e.signIn(e.browser(), e.claim().GetString("connection"), idClaims("ann", annMail, true, nil))
	e.must(e.admin(http.MethodPatch, "/api/orgs/"+orgP1+"/sso/connections/"+e.claim().GetString("connection"), `{"enabled":false}`), 200)

	if rec := e.admin(http.MethodDelete, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID, ""); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}

	e.unpublish()

	if back := e.signIn(e.browser(), e.takeDomain(), idClaims("not-ann", annMail, true, nil)); back.Query().Get("sso_error") != "linked_elsewhere" {
		t.Fatalf("a claim that was released leaves the same accounts behind: %s", back)
	}
}

func TestSSOLapseSuspendsOnlyWhatCameThroughTheDomain(t *testing.T) {
	connID := ""

	e := newLapsedEnv(t, func(e *recheckEnv) {
		connID = e.claim().GetString("connection")

		for sub, data := range map[string]map[string]any{
			"max": {"source": "manual"},               // added by hand
			"sue": {"status": "suspended"},            // suspended by an administrator
			"own": {"role": "owner", "source": "sso"}, // the only owner left, below
		} {
			e.signIn(e.browser(), connID, idClaims(sub, sub+"@"+ssoDomain, true, nil))
			e.setMember(e.memberOf(orgP1, sub+"@"+ssoDomain), data)
		}

		owners, err := e.app.FindRecordsByFilter(core.CollectionNameOrgMembers, "org='"+orgP1+"' && role='owner'", "", 0, 0)
		orgMust(t, err)

		for _, o := range owners {
			if o.Id != e.memberOf(orgP1, "own@"+ssoDomain).Id {
				e.setMember(o, map[string]any{"status": "suspended"})
			}
		}
	})

	status := func(name string) string { return e.memberOf(orgP1, name+"@"+ssoDomain).GetString("status") }

	if status("ann") != "suspended" || status("max") != "active" || status("own") != "active" {
		t.Fatalf("ann %s, max (by hand) %s, own (the last owner) %s", status("ann"), status("max"), status("own"))
	}

	rows, err := e.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_domain_lapsed'", "", 0, 0)
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].GetString("meta"), `"suspended":1`) ||
		!strings.Contains(rows[0].GetString("meta"), e.memberOf(orgP1, "own@"+ssoDomain).Id) {
		t.Fatalf("the audit entry counts them and names the owner that was kept: %v %v", rows, err)
	}

	// the organization proves the domain again: what the lapse suspended comes back, nothing else
	e.setMember(e.memberOf(orgP1, "alice@orgs.test"), map[string]any{"status": "active"})
	e.publishTXT(e.domainID, ssoDomain)

	if got := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID+"/verify", ""), 200); got["verified"] != true {
		t.Fatalf("expected verified: %v", got)
	}

	if status("ann") != "active" || status("sue") != "suspended" {
		t.Fatalf("ann %s, sue (suspended by an administrator) %s", status("ann"), status("sue"))
	}
}

func TestSSODomainWarningsReachSomebodyOutsideTheDomain(t *testing.T) {
	e := newRecheckEnv(t)

	owners, err := e.app.FindRecordsByFilter(core.CollectionNameOrgMembers, "org='"+orgP1+"' && (role='owner' || role='admin')", "", 0, 0)
	orgMust(t, err)

	for i, o := range owners {
		u, err := e.app.FindRecordById("users", o.GetString("user"))
		orgMust(t, err)
		u.SetEmail("admin" + strings.Repeat("x", i) + "@" + ssoDomain)
		orgMust(t, e.app.UnsafeWithoutHooks().SaveNoValidate(u))
	}

	e.unpublish()
	e.days(2)

	for _, m := range e.app.TestMailer.Messages() {
		if !strings.HasSuffix(m.To[0].Address, "@"+ssoDomain) {
			return
		}
	}

	t.Fatal("mail to the lost domain may reach nobody, or its next owner: a superuser is told as well")
}
