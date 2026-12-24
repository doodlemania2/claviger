package apis_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/sso/samltest"
)

// The SAML routes are for the people who manage the organization, except the
// metadata, which holds no secret.
func TestSAMLRoutes(t *testing.T) {
	t.Setenv("pb_test_env", "0123456789abcdef0123456789abcdef")

	env := newSSOEnv(t)
	idp := samltest.New(t)

	create := func(body map[string]any) string {
		raw, err := json.Marshal(body)
		orgMust(t, err)
		out := env.must(env.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/connections", string(raw)), 200)
		id, _ := out["id"].(string)

		return id
	}

	saml := create(map[string]any{"type": "saml", "name": "SAML", "config": map[string]any{"metadataXml": string(idp.MetadataXML())}})
	oidcID := create(map[string]any{"name": "OIDC", "issuer": env.idp.srv.URL, "clientId": ssoClientID, "clientSecret": ssoClientSecret})

	base := "/api/orgs/" + orgP1 + "/sso/connections/"

	t.Run("metadata is for SAML connections only", func(t *testing.T) {
		rec := env.browser().do(http.MethodGet, "/api/sso/"+saml+"/saml/metadata", "", nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/api/sso/"+saml+"/saml/metadata") ||
			!strings.Contains(rec.Header().Get("Content-Type"), "samlmetadata") {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}

		for _, id := range []string{oidcID, "nosuchconnect01"} {
			if got := env.browser().do(http.MethodGet, "/api/sso/"+id+"/saml/metadata", "", nil); got.Code != 404 {
				t.Errorf("%s: %d", id, got.Code)
			}
		}
	})

	t.Run("only a manager reads or changes keys", func(t *testing.T) {
		for _, who := range []string{"carol", "dave", "erin"} {
			for _, c := range [][3]string{
				{http.MethodGet, saml + "/saml/keys", ""},
				{http.MethodPost, saml + "/saml/keys", `{"action":"create"}`},
				{http.MethodPost, saml + "/test", ""},
			} {
				if rec := env.as(who, c[0], base+c[1], c[2]); rec.Code < 400 || rec.Code >= 500 {
					t.Errorf("%s %s %s: %d %s", who, c[0], c[1], rec.Code, rec.Body.String())
				}
			}
		}

		if out := env.must(env.admin(http.MethodGet, base+saml+"/saml/keys", ""), 200); len(out["items"].([]any)) != 0 {
			t.Errorf("keys were made: %v", out)
		}
	})

	t.Run("key steps in order", func(t *testing.T) {
		env.must(env.admin(http.MethodPost, base+saml+"/saml/keys", `{"action":"retire"}`), 409)
		env.must(env.admin(http.MethodPost, base+saml+"/saml/keys", `{"action":"explode"}`), 400)
		env.must(env.admin(http.MethodPost, base+saml+"/saml/keys", `{`), 400)

		out := env.must(env.admin(http.MethodPost, base+saml+"/saml/keys", `{"action":"create"}`), 200)
		if len(out["items"].([]any)) != 1 {
			t.Fatalf("%v", out)
		}

		list := env.admin(http.MethodGet, base+saml+"/saml/keys", "")
		env.must(list, 200)
		if strings.Contains(list.Body.String(), "PRIVATE") {
			t.Error("the list holds a private key")
		}
	})

	t.Run("test connection", func(t *testing.T) {
		if out := env.must(env.admin(http.MethodPost, base+saml+"/test", ""), 200); out["ok"] != true {
			t.Errorf("SAML: %v", out)
		}

		if out := env.must(env.admin(http.MethodPost, base+oidcID+"/test", ""), 200); out["ok"] != true {
			t.Errorf("OIDC: %v", out)
		}

		env.must(env.admin(http.MethodPost, base+"nosuchconnect01/test", ""), 404)
	})
}
