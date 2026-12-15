package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (key hardening): "sign out everywhere" ends the keys of the
// account too, whichever route does it.

func (env *apiKeyEnv) firstId(collection string) string {
	env.t.Helper()

	all, err := env.app.FindAllRecords(collection)
	if err != nil || len(all) == 0 {
		env.t.Fatalf("no %s fixture: %v", collection, err)
	}

	return all[0].Id
}

func TestSignOutOthersRevokesTheKeysOfTheAccount(t *testing.T) {
	t.Parallel()
	env := newSessionEnv(t)

	_, key := env.mint("users", sessUserId, "*")
	_, otherKey := env.mint("clients", env.firstId("clients"), "*")
	current := env.mustLogin("users", "test@example.com", "1234567890")

	if s := env.status("POST", "/api/sessions/revoke-others", "", current); s != http.StatusOK {
		t.Fatalf("revoke-others: %d", s)
	}
	if !env.keyRevoked(key) {
		t.Error("revoke-others left the key of the account alive")
	}
	if env.keyRevoked(otherKey) {
		t.Error("revoke-others revoked the key of another account")
	}
}

func TestAdminRevokeAllRevokesTheKeysOfTheAccount(t *testing.T) {
	t.Parallel()

	for _, invalidate := range []string{"false", "true"} {
		t.Run("invalidateAllTokens="+invalidate, func(t *testing.T) {
			t.Parallel()
			env := newSessionEnv(t)

			_, key := env.mint("users", sessUserId, "*")
			_, otherKey := env.mint("clients", env.firstId("clients"), "*")
			su := env.mustLogin("_superusers", "test@example.com", "1234567890")

			body := `{"collection":"users","record":"` + sessUserId + `","invalidateAllTokens":` + invalidate + `}`
			if s := env.status("POST", "/api/sessions/revoke-all", body, su); s != http.StatusOK {
				t.Fatalf("revoke-all: %d", s)
			}
			if !env.keyRevoked(key) {
				t.Error("revoke-all left the key of the account alive")
			}
			if env.keyRevoked(otherKey) {
				t.Error("revoke-all revoked the key of another account")
			}
		})
	}
}

// an administrator revoking everything of a superuser ends that superuser's keys
func TestAdminRevokeAllOfASuperuserRevokesItsKeys(t *testing.T) {
	t.Parallel()
	env := newSessionEnv(t)

	_, key := env.mint("_superusers", sessSuperId, "*")
	su := env.mustLogin("_superusers", "test@example.com", "1234567890")

	body := `{"collection":"_superusers","record":"` + sessSuperId + `"}`
	if s := env.status("POST", "/api/sessions/revoke-all", body, su); s != http.StatusOK {
		t.Fatalf("revoke-all: %d", s)
	}
	if !env.keyRevoked(key) {
		t.Error("revoke-all left the key of the superuser alive")
	}
}

func TestAPIKeysDieWithTheirOwnerThroughTheDeleteRoute(t *testing.T) {
	t.Parallel()
	env := newSessionEnv(t)

	keyToken, key := env.mint("users", sessUserId, "*")
	su := env.mustLogin("_superusers", "test@example.com", "1234567890")

	if s := env.status("DELETE", "/api/collections/users/records/"+sessUserId, "", su); s != http.StatusNoContent {
		t.Fatalf("delete: %d", s)
	}
	if _, err := env.app.FindRecordById(core.CollectionNameAPIKeys, key.Id); err == nil {
		t.Error("the key row of a deleted owner survived")
	}
	if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", s)
	}
}
