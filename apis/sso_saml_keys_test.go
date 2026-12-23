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

func (e *samlEnv) connection(id string) *core.Record {
	e.t.Helper()

	rec, err := e.app.FindRecordById(core.CollectionNameSSOConnections, id)
	orgMust(e.t, err)

	return rec
}

func TestSAMLKeysNeedTheEncryptionKey(t *testing.T) {
	url := func(id string) string { return "/api/orgs/" + orgP1 + "/sso/connections/" + id }

	t.Run("without it neither option can be turned on, nor a key made", func(t *testing.T) {
		env := newSAMLEnv(t)
		t.Setenv(env.app.EncryptionEnv(), "")

		connID := env.setupSAML(samlSetup{Enabled: true})
		for _, k := range []string{"signRequests", "encryptedAssertions"} {
			body := `{"config":{"metadataUrl":"https://idp.example.org/m","` + k + `":true}}`
			if rec := env.admin(http.MethodPatch, url(connID), body); rec.Code != 400 || !strings.Contains(rec.Body.String(), "encryption key") {
				t.Errorf("%s: %d %s", k, rec.Code, rec.Body.String())
			}
		}

		if code, body := env.keysOp("alice", connID, "create"); code != 409 || env.connection(connID).GetString("samlKeys") != "" {
			t.Errorf("create: %d %s", code, body)
		}
	})

	t.Run("a connection that has unsealed keys keeps working, says so, and is sealed when it can be", func(t *testing.T) {
		env := newSAMLEnv(t)
		name := env.app.EncryptionEnv()
		t.Setenv(name, strings.Repeat("k", 32))

		connID := env.setupSAML(samlSetup{Enabled: true, Authoritative: true, Config: map[string]any{"signRequests": true}})
		rec := env.connection(connID)
		plain, err := core.OpenSSOSecret(env.app, rec.GetString("samlKeys"))
		orgMust(t, err)
		rec.Set("samlKeys", plain)
		orgMust(t, env.app.UnsafeWithoutHooks().SaveNoValidate(rec))

		t.Setenv(name, "")

		if got := env.admin(http.MethodPatch, url(connID), `{"name":"Renamed"}`); got.Code != 200 || !strings.Contains(got.Body.String(), "saml_keys_unsealed") {
			t.Fatalf("it can still be changed, with a notice: %d %s", got.Code, got.Body.String())
		}

		if _, start := env.start(env.browser(), connID); !strings.Contains(start.Header().Get("Location"), "&Signature=") {
			t.Fatal("it still signs")
		}

		t.Setenv(name, strings.Repeat("k", 32))
		env.runDaily()

		if got := env.connection(connID).GetString("samlKeys"); !strings.HasPrefix(got, "sso:enc:v1:") {
			t.Fatalf("the daily job seals them: %.20q", got)
		}
	})
}

func TestSAMLSealedKeysWithoutTheEncryptionKey(t *testing.T) {
	env := newSAMLEnv(t)
	name := env.app.EncryptionEnv()
	t.Setenv(name, strings.Repeat("k", 32))

	connID := env.setupSAML(samlSetup{Enabled: true, Authoritative: true, Config: map[string]any{"signRequests": true}})
	stored := env.connection(connID).GetString("samlKeys")

	for what, key := range map[string]string{"absent": "", "another": strings.Repeat("z", 32)} {
		t.Run(what, func(t *testing.T) {
			t.Setenv(name, key)

			rec := env.browser().do(http.MethodGet, "/api/sso/start?connection="+connID+"&returnTo=%2Foidc%2Flogin", "", nil)
			if rec.Code < 400 || rec.Header().Get("Location") != "" {
				t.Fatalf("no unsigned request may go out: %d %s", rec.Code, rec.Header().Get("Location"))
			}

			keysURL := "/api/orgs/" + orgP1 + "/sso/connections/" + connID + "/saml/keys"
			if got := env.admin(http.MethodGet, keysURL, ""); got.Code != 409 || !strings.Contains(got.Body.String(), "encryption key") {
				t.Fatalf("the administrator learns why: %d %s", got.Code, got.Body.String())
			}

			if code, _ := env.keysOp("alice", connID, "rotate"); code != 409 || env.connection(connID).GetString("samlKeys") != stored {
				t.Fatalf("the keys must stay as they are: %d", code)
			}
		})
	}
}
