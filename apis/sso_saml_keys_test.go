package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso/samltest"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local (Claviger #92): the SP keys of a SAML connection through the routes.

func (e *samlEnv) keysOp(who, connID, action string) (int, string) {
	rec := e.as(who, http.MethodPost, "/api/orgs/"+orgP1+"/sso/connections/"+connID+"/saml/keys", `{"action":"`+action+`"}`)

	return rec.Code, rec.Body.String()
}

func TestSAMLSigningKeysThroughTheRoutes(t *testing.T) {
	env := newSAMLEnv(t)
	t.Setenv(env.app.EncryptionEnv(), strings.Repeat("k", 32))

	connID := env.setupSAML(samlSetup{Enabled: true, Authoritative: true, Config: map[string]any{"signRequests": true}})
	keysURL := "/api/orgs/" + orgP1 + "/sso/connections/" + connID + "/saml/keys"

	conn, err := env.app.FindRecordById(core.CollectionNameSSOConnections, connID)
	orgMust(t, err)

	stored := conn.GetString("samlKeys")
	if !strings.HasPrefix(stored, "sso:enc:v1:") {
		t.Fatalf("turning signing on makes a key, stored sealed: %.40q", stored)
	}

	got := env.admin(http.MethodGet, keysURL, "")
	if got.Code != 200 || strings.Count(got.Body.String(), "BEGIN CERTIFICATE") != 2 || strings.Contains(got.Body.String(), "PRIVATE") ||
		strings.Contains(got.Body.String(), `"key"`) {
		t.Fatalf("the list shows certificates and never a private key: %d %s", got.Code, got.Body.String())
	}

	view := env.admin(http.MethodGet, "/api/orgs/"+orgP1+"/sso/connections/"+connID, "").Body.String()
	if strings.Contains(view, "samlKeys") || strings.Contains(view, "sso:enc") {
		t.Fatalf("the connection must not carry the keys: %s", view)
	}

	if code, body := env.keysOp("carol", connID, "rotate"); code != http.StatusForbidden {
		t.Fatalf("only managers rotate: %d %s", code, body)
	}

	for _, step := range []struct {
		action string
		code   int
	}{{"activate", 409}, {"rotate", 200}, {"rotate", 409}, {"activate", 200}, {"retire", 200}, {"nope", 400}} {
		if code, body := env.keysOp("alice", connID, step.action); code != step.code || strings.Contains(body, "PRIVATE") {
			t.Fatalf("%s: expected %d, got %d %s", step.action, step.code, code, body)
		}
	}

	conn, err = env.app.FindRecordById(core.CollectionNameSSOConnections, connID)
	orgMust(t, err)

	if conn.GetString("samlKeys") == stored {
		t.Fatal("the rotation must replace the stored key")
	}

	entries, err := env.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_saml_keys'", "", 0, 0)
	if err != nil || len(entries) != 3 {
		t.Fatalf("each change of the keys is audited: %d %v", len(entries), err)
	}

	all, _ := env.app.FindAllRecords(core.CollectionNameAuditLog)
	for _, e := range all {
		if strings.Contains(tests.CompactJSON(e.GetString("after"))+tests.CompactJSON(e.GetString("before")), "sso:enc") {
			t.Fatal("the audit log must not hold the sealed keys")
		}
	}

	// and the sign-in still works with a signed request
	b := env.browser()
	req, start := env.start(b, connID)

	if !strings.Contains(start.Header().Get("Location"), "&Signature=") {
		t.Fatal("the request should be signed")
	}

	if back := env.acs(b, req.RelayState, env.saml.Response(t, req, samltest.Options{Email: "sam@" + ssoDomain})); back.Query().Get("sso_code") == "" {
		t.Fatalf("expected a sign-in: %s", back)
	}
}

func TestSAMLTestActionWarnsWhenTheProviderWantsSignedRequests(t *testing.T) {
	env := newSAMLEnv(t)
	xml := strings.Replace(string(env.saml.MetadataXML()), `WantAuthnRequestsSigned="false"`, `WantAuthnRequestsSigned="true"`, 1)
	connID := env.setupSAML(samlSetup{Config: map[string]any{"metadataXml": xml}})

	rec := env.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/connections/"+connID+"/test", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "provider_wants_signed_requests") {
		t.Fatalf("expected a warning: %d %s", rec.Code, rec.Body.String())
	}
}
