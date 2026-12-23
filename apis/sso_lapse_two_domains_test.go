package apis_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
)

// Fork-local (Claviger #92): an organization moves to a new domain on the same
// connection and lets the old one lapse. The provider asserts the new address,
// but the account still has the old one, whose next owner can reset the password.

const movedDomain = "moved.example.org"

// newMovedEnv: ann is suspended by the lapse of ssoDomain, and the connection
// has a verified claim for movedDomain.
func newMovedEnv(t *testing.T) (e *recheckEnv, connID, memberID string) {
	t.Helper()

	e = newLapsedEnv(t, nil)
	connID, memberID = e.claim().GetString("connection"), e.memberOf(orgP1, annMail).Id

	dom := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains", `{"domain":"`+movedDomain+`","connection":"`+connID+`"}`), 200)
	id, _ := dom["id"].(string)
	e.publishTXT(id, movedDomain)

	if got := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+id+"/verify", ""), 200); got["verified"] != true {
		t.Fatalf("expected verified: %v", got)
	}

	return e, connID, memberID
}

func (e *recheckEnv) memberStatus(id string) string {
	e.t.Helper()

	m, err := e.app.FindRecordById(core.CollectionNameOrgMembers, id)
	orgMust(e.t, err)

	return m.GetString("status")
}

func (e *recheckEnv) lapsedMembersNotice(connID string) string {
	e.t.Helper()

	conn, err := e.app.FindRecordById(core.CollectionNameSSOConnections, connID)
	orgMust(e.t, err)

	notices := sso.ConnectionNotices(e.app, conn)
	if i := slices.IndexFunc(notices, func(n sso.Notice) bool { return n.Code == "lapsed_members" }); i >= 0 {
		return notices[i].Message
	}

	return ""
}

func TestSSOLapseReturnNeedsTheAddressAtAVerifiedDomain(t *testing.T) {
	e, connID, member := newMovedEnv(t)

	signIn := func() string {
		return e.signIn(e.browser(), connID, idClaims("ann", "ann@"+movedDomain, true, nil)).Query().Get("sso_error")
	}

	if got := signIn(); got != "address_lapsed" || e.memberStatus(member) != "suspended" {
		t.Fatalf("the account still has the address of the lapsed domain: %q, %s", got, e.memberStatus(member))
	}

	if got := e.lapsedMembersNotice(connID); !strings.Contains(got, annMail) {
		t.Fatalf("the administrators see who is stuck, and why: %q", got)
	}

	// the address of the account moves as well
	u, err := e.app.FindAuthRecordByEmail("users", annMail)
	orgMust(t, err)
	u.SetEmail("ann@" + movedDomain)
	orgMust(t, e.app.Save(u))
	seedPasskey(t, e.app, u, "meanwhile")
	e.setMember(e.memberOf(orgP1, "ann@"+movedDomain), map[string]any{"ssoLapsedSince": ""})

	if e.lapsedMembersNotice(connID) != "" {
		t.Error("nothing is left to do for the administrators")
	}

	if got := signIn(); got != "" || e.memberStatus(member) != "active" {
		t.Fatalf("ann should be back: %q, %s", got, e.memberStatus(member))
	}

	if passkeyCount(t, e.app, u) != 0 {
		t.Error("this return cleans up as well")
	}
}

func TestSSOLapsedMemberIsNotReactivatedSilently(t *testing.T) {
	e, _, member := newMovedEnv(t)
	target := "/api/orgs/" + orgP1 + "/members/" + member

	res := e.admin(http.MethodPatch, target, `{"status":"active"}`)
	if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), ssoDomain) || e.memberStatus(member) != "suspended" {
		t.Fatalf("reactivating by hand needs a warning: %d %s", res.Code, res.Body)
	}

	e.must(e.admin(http.MethodPatch, target, `{"role":"viewer"}`), 200) // anything else is as before

	// a directory that says "active" does not lift it
	org, err := e.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(t, err)
	m, err := e.app.FindRecordById(core.CollectionNameOrgMembers, member)
	orgMust(t, err)

	ann, err := e.app.FindAuthRecordByEmail("users", annMail)
	orgMust(t, err)

	active := true
	if _, _, err := core.SCIMUpdateUser(e.app, t.Context(), org, m, ann, core.SCIMUserAttrs{Active: &active}); err != nil || e.memberStatus(member) != "suspended" {
		t.Fatalf("SCIM must leave it suspended: %v %s", err, e.memberStatus(member))
	}

	// leaving would lose the note, and the next sign-in would add a new membership
	token, err := ann.NewAuthToken()
	orgMust(t, err)

	if res := e.browser().do(http.MethodDelete, target, "", map[string]string{"Authorization": token}); res.Code != http.StatusConflict {
		t.Fatalf("a member whom a lapse suspended cannot leave: %d %s", res.Code, res.Body)
	}

	e.must(e.admin(http.MethodPatch, target, `{"status":"active","confirmLapsedDomain":true}`), 200)

	if e.memberStatus(member) != "active" {
		t.Fatal("an administrator can decide")
	}
}
