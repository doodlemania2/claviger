package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// A request body that is not an object is a 400 and writes nothing.
func TestPastoralVaultPutRefusesAnUnreadableBody(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	for name, body := range map[string]any{"a string": "recoveryWrap", "a number": 7, "a list": []string{"x"}} {
		if s, resp := env.do(http.MethodPut, "/api/pastoral-vault", body, env.fresh("dave")); s != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, s, resp)
		}
	}

	if core.FindVaultKey(env.app, orgP1, orgUserID("dave")) != nil {
		t.Fatal("nothing may be stored")
	}
}
