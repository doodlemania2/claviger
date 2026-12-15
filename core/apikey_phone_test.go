package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local: the "phone:<auth collection>" scope of an API key.
func TestAPIKeyPhoneScope(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	for _, scope := range []string{"phone:users", "phone:clients"} {
		got, err := core.ValidateAPIKeyScopes(app, []string{scope, scope})
		if err != nil || len(got) != 1 || got[0] != scope {
			t.Errorf("%q: got %v, %v", scope, got, err)
		}
	}

	for _, scope := range []string{"phone:", "phone:nope", "phone:_superusers", "phone:demo2", "phone:_apiKeys", "phone:users:read"} {
		if _, err := core.ValidateAPIKeyScopes(app, []string{scope}); err == nil {
			t.Errorf("scope %q should be refused", scope)
		}
	}

	key := &core.APIKeyInfo{Scopes: []string{"phone:users"}}
	if !key.CanSetPhone("users") {
		t.Error("the scope must allow its own collection")
	}
	for _, name := range []string{"clients", "_superusers", core.CollectionNameAPIKeys, ""} {
		if key.CanSetPhone(name) {
			t.Errorf("the scope must not allow %q", name)
		}
	}

	// the other scopes and "*" do not grant it, and it grants none of them
	for _, scopes := range [][]string{{"*"}, {"manage:users"}, {"provision:users"}, {"collection:users:write"}} {
		if (&core.APIKeyInfo{Scopes: scopes}).CanSetPhone("users") {
			t.Errorf("%v must not grant the phone scope", scopes)
		}
	}
	if key.CanManage("users") || key.CanProvision("users") || key.Allows("users", core.APIKeyScopeWrite) {
		t.Error("the phone scope must not grant another scope")
	}
}
