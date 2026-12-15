package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local (key hardening): the manage, provision and phone scopes are for
// superuser-owned keys only.

func TestAPIKeySuperuserOnlyScopes(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	user, _ := app.FindRecordById("users", ownerTestUserId)
	su, _ := app.FindRecordById("_superusers", ownerTestSuperuserId)

	for _, scope := range []string{"phone:users", "manage:users", "provision:users"} {
		if err := core.ValidateAPIKeyRestrictedScopes(user, []string{"*", scope}); err == nil {
			t.Errorf("%s: an ordinary account must not hold it", scope)
		}
		if err := core.ValidateAPIKeyRestrictedScopes(su, []string{"*", scope}); err != nil {
			t.Errorf("%s: a superuser may hold it: %v", scope, err)
		}
	}
	if err := core.ValidateAPIKeyRestrictedScopes(user, []string{"*", "collection:users:read"}); err != nil {
		t.Errorf("plain scopes are open to everyone: %v", err)
	}

	// a row written by hand for an ordinary account carries none of them when it is used
	key, _ := mintOwnerKey(t, app, user, "provision:clients", "manage:clients", "phone:users", "collection:users:read")
	_, info, err := core.AuthenticateAPIKey(app, key)
	if err != nil {
		t.Fatal(err)
	}
	if info.CanProvision("clients") || info.CanManage("clients") || info.CanSetPhone("users") || !info.Allows("users", "read") {
		t.Errorf("effective scopes of an ordinary owner: %v", info.Scopes)
	}

	key, _ = mintOwnerKey(t, app, su, "provision:clients", "manage:clients", "phone:users")
	_, info, err = core.AuthenticateAPIKey(app, key)
	if err != nil {
		t.Fatal(err)
	}
	if !info.CanProvision("clients") || !info.CanManage("clients") || !info.CanSetPhone("users") {
		t.Errorf("a superuser's key lost scopes: %v", info.Scopes)
	}
}
