package apis_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tests"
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
			"eve": {},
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
	if err != nil || len(rows) != 1 || !strings.Contains(tests.CompactJSON(rows[0].GetString("meta")), `"suspended":2`) ||
		!strings.Contains(rows[0].GetString("meta"), e.memberOf(orgP1, "own@"+ssoDomain).Id) {
		t.Fatalf("the audit entry counts them and names the owner that was kept: %v %v", rows, err)
	}

	conn, err := e.app.FindRecordById(core.CollectionNameSSOConnections, connID)
	orgMust(t, err)

	lastOwner := func() bool {
		return slices.ContainsFunc(sso.ConnectionNotices(e.app, conn), func(n sso.Notice) bool { return n.Code == "last_owner_lapsed_domain" })
	}
	if !lastOwner() {
		t.Error("every owner is at a lapsed domain: the administrators should make another one")
	}

	// an administrator decides about eve in the meantime
	e.setMember(e.memberOf(orgP1, "alice@orgs.test"), map[string]any{"status": "active"})

	if lastOwner() {
		t.Error("alice is an owner at another domain")
	}

	for _, st := range []string{"active", "suspended"} {
		m := e.memberOf(orgP1, "eve@"+ssoDomain)
		m.Set("status", st)
		orgMust(t, e.app.Save(m))
	}

	// the organization proves the domain again: people come back as they sign in
	e.setMember(e.memberOf(orgP1, "alice@orgs.test"), map[string]any{"status": "active"})
	e.publishTXT(e.domainID, ssoDomain)

	if got := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID+"/verify", ""), 200); got["verified"] != true {
		t.Fatalf("expected verified: %v", got)
	}

	if status("ann") != "suspended" {
		t.Fatalf("ann has to sign in first, somebody else may have reset the password: %s", status("ann"))
	}

	key := func() string {
		u, err := e.app.FindAuthRecordByEmail("users", annMail)
		orgMust(t, err)

		return u.TokenKey()
	}
	old := key()

	for _, sub := range []string{"ann", "sue", "eve"} {
		e.signIn(e.browser(), connID, idClaims(sub, sub+"@"+ssoDomain, true, nil))
	}

	if status("ann") != "active" || status("sue") != "suspended" || status("eve") != "suspended" {
		t.Fatalf("ann %s; suspended by an administrator: sue %s, eve %s", status("ann"), status("sue"), status("eve"))
	}

	fresh := key()
	if fresh == old {
		t.Fatal("the sessions from during the lapse must end")
	}

	if e.signIn(e.browser(), connID, idClaims("ann", annMail, true, nil)); key() != fresh {
		t.Fatal("only the first sign-in ends them")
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
