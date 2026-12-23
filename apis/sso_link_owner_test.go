package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): an organization that replaces its own connection
// must not lock its people out, whatever became of the audit log.

// replacedConnection lets ann (source sso) and max (added by hand) sign in,
// deletes the connection and empties the audit log.
func replacedConnection(t *testing.T) *recheckEnv {
	t.Helper()

	e := newRecheckEnv(t)
	connID := e.claim().GetString("connection")

	for _, sub := range []string{"ann", "max"} {
		if back := e.signIn(e.browser(), connID, idClaims(sub, sub+"@"+ssoDomain, true, nil)); back.Query().Get("sso_code") == "" {
			t.Fatalf("expected a sign-in: %s", back)
		}
	}

	e.setMember(e.memberOf(orgP1, "max@"+ssoDomain), map[string]any{"source": "manual"})

	if rec := e.admin(http.MethodDelete, "/api/orgs/"+orgP1+"/sso/connections/"+connID, ""); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code, rec.Body.String())
	}

	_, err := e.app.NonconcurrentDB().NewQuery("DELETE FROM {{" + core.CollectionNameAuditLog + "}}").Execute()
	orgMust(t, err)

	return e
}

func (e *recheckEnv) signInCode(connID, sub string) string {
	back := e.signIn(e.browser(), connID, idClaims(sub+"-new", sub+"@"+ssoDomain, true, nil))
	if back.Query().Get("sso_code") != "" {
		return "ok"
	}

	return back.Query().Get("sso_error")
}

func TestSSOReplacedConnectionKeepsItsPeople(t *testing.T) {
	t.Run("its own organization", func(t *testing.T) {
		e := replacedConnection(t)
		connID, _ := e.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})

		for _, sub := range []string{"ann", "max"} {
			if got := e.signInCode(connID, sub); got != "ok" {
				t.Errorf("%s: %s", sub, got)
			}
		}
	})

	t.Run("another organization", func(t *testing.T) {
		e := replacedConnection(t)
		connID := e.takeDomain()

		for _, sub := range []string{"ann", "max"} {
			if got := e.signInCode(connID, sub); got != "linked_elsewhere" {
				t.Errorf("%s: %s", sub, got)
			}
		}
	})
}

func TestSSOConnectionDeletedByAnEarlierVersion(t *testing.T) {
	e := replacedConnection(t)

	org, err := e.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(t, err)
	org.Set("ssoRetiredConnections", nil)
	orgMust(t, e.app.UnsafeWithoutHooks().SaveNoValidate(org))

	connID, _ := e.setupConnection(ssoSetup{Enabled: true, JIT: true, Verified: true})

	if got := e.signInCode(connID, "max"); got != "linked_elsewhere" {
		t.Fatalf("nothing says yet whose link it is: %s", got)
	}

	// what the migration runs: ann's only link is to that connection, and her
	// membership came from single sign-on, so the connection was P1's
	orgMust(t, core.BackfillRetiredSSOConnections(e.app))

	for _, sub := range []string{"max", "ann"} {
		if got := e.signInCode(connID, sub); got != "ok" {
			t.Errorf("%s: %s", sub, got)
		}
	}
}
