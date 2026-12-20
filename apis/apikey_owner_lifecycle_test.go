package apis_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local (key hardening): a key dies with the token key of its owner.

const lifecyclePassword = "1234567890"

// keyOwner sets a known password on an account and returns it with a fresh
// key and the account's own bearer token.
func (env *apiKeyEnv) keyOwner(collection, id string) (owner *core.Record, key *core.Record, keyToken, authToken string) {
	env.t.Helper()

	owner, err := env.app.FindRecordById(collection, id)
	if err != nil {
		env.t.Fatal(err)
	}
	owner.SetPassword(lifecyclePassword)
	if err := env.app.Save(owner); err != nil {
		env.t.Fatal(err)
	}
	keyToken, key = env.mint(collection, id, "*")
	authToken = env.tokenFor(collection, id)

	return owner, key, keyToken, authToken
}

// keyStatus is the status of a request made with the key: 401 when the key is
// dead, anything else (the collection rules answer 200 or 403) when it is alive.
func (env *apiKeyEnv) keyStatus(keyToken string) int {
	env.t.Helper()

	s, _ := env.do("GET", "/api/collections/users/records", ``, keyToken)

	return s
}

func (env *apiKeyEnv) keyRevoked(key *core.Record) bool {
	env.t.Helper()

	return mustFind(env.t, env.app, core.CollectionNameAPIKeys, key.Id).GetBool("revoked")
}

func TestAPIKeyDiesWithThePasswordChangeOfItsOwner(t *testing.T) {
	t.Parallel()

	for _, o := range []struct{ name, collection, id string }{
		{"user", "users", akUserId},
		{"superuser", "_superusers", akSuperuserId},
	} {
		t.Run(o.name, func(t *testing.T) {
			t.Parallel()
			env := newAPIKeyEnv(t)
			_, key, keyToken, authToken := env.keyOwner(o.collection, o.id)
			url := "/api/collections/" + o.collection + "/records/" + o.id

			if s := env.keyStatus(keyToken); s == http.StatusUnauthorized {
				t.Fatal("the key must work first")
			}

			body := `{"oldPassword":"` + lifecyclePassword + `","password":"0987654321","passwordConfirm":"0987654321"}`
			if s, b := env.do("PATCH", url, body, authToken); s != http.StatusOK {
				t.Fatalf("password change: %d %s", s, b)
			}

			if !env.keyRevoked(key) {
				t.Error("the key was not revoked")
			}
			if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
				t.Errorf("the key after the change: expected 401, got %d", s)
			}
			if _, err := env.app.FindAuthRecordByToken(authToken, core.TokenTypeAuth); err == nil {
				t.Error("the plain token still works, so the change did not rotate the token key")
			}
		})
	}
}

func TestAPIKeyDiesWithTheEmailChangeOfItsOwner(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)
	_, key, keyToken, _ := env.keyOwner("users", akUserId)

	// a user cannot edit its own address; an operator can
	if s, b := env.do("PATCH", "/api/collections/users/records/"+akUserId, `{"email":"moved@example.com"}`, env.tokenFor("_superusers", akSuperuserId)); s != http.StatusOK {
		t.Fatalf("email change: %d %s", s, b)
	}
	if !env.keyRevoked(key) {
		t.Error("the key was not revoked")
	}
	if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", s)
	}
}

func TestAPIKeySurvivesOrdinaryUse(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)
	_, key, keyToken, _ := env.keyOwner("users", akUserId)
	col, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.MFA.Enabled = false
	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	// a plain password sign-in, a failed one, and the key's own use
	if s, b := env.do("POST", "/api/collections/users/auth-with-password", `{"identity":"test@example.com","password":"`+lifecyclePassword+`"}`, ""); s != http.StatusOK {
		t.Fatalf("sign-in: %d %s", s, b)
	}
	env.do("POST", "/api/collections/users/auth-with-password", `{"identity":"test@example.com","password":"wrongwrong"}`, "")
	for range 3 {
		if s := env.keyStatus(keyToken); s == http.StatusUnauthorized {
			t.Fatal("the key stopped working")
		}
	}
	if s, b := env.do("POST", "/api/collections/users/auth-refresh", ``, env.tokenFor("users", akUserId)); s != http.StatusOK {
		t.Fatalf("auth refresh: %d %s", s, b)
	}

	if env.keyRevoked(key) {
		t.Error("an ordinary sign-in, refresh or key use revoked the key")
	}
}

func TestAPIKeyRevokeFailureFailsThePasswordChange(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)
	owner, key, keyToken, authToken := env.keyOwner("users", akUserId)

	release := tests.BlockWrites(t, env.app, "block_key_revoke_api", core.CollectionNameAPIKeys, "UPDATE", "")

	body := `{"oldPassword":"` + lifecyclePassword + `","password":"0987654321","passwordConfirm":"0987654321"}`
	if s, b := env.do("PATCH", "/api/collections/users/records/"+akUserId, body, authToken); s < 400 {
		t.Fatalf("the change must fail: %d %s", s, b)
	}
	release()

	fresh := mustFind(t, env.app, "users", akUserId)
	if fresh.TokenKey() != owner.TokenKey() || !fresh.ValidatePassword(lifecyclePassword) {
		t.Error("a failed revoke left the account changed")
	}
	if env.keyRevoked(key) {
		t.Error("the key was revoked")
	}
	if s := env.keyStatus(keyToken); s == http.StatusUnauthorized {
		t.Error("the key must still work")
	}
}

func TestAPIKeyListShowsARevokedKey(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)
	owner, _, _, _ := env.keyOwner("users", akUserId)
	owner.RefreshTokenKey()
	if err := env.app.Save(owner); err != nil {
		t.Fatal(err)
	}

	// the owner's old token is dead, a fresh one lists its keys: the row is kept and says revoked
	fresh := env.tokenFor("users", akUserId)
	s, b := env.do("GET", "/api/apikeys", ``, fresh)
	if s != http.StatusOK || !strings.Contains(b, `"revoked":true`) {
		t.Errorf("the list must show the key as revoked: %d %s", s, b)
	}
}

func TestAPIKeysDieWithTheirOwnerThroughTheAPI(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)
	owner, key, keyToken, _ := env.keyOwner("users", akUserId)

	if err := env.app.Delete(owner); err != nil {
		t.Fatal(err)
	}
	if _, err := env.app.FindRecordById(core.CollectionNameAPIKeys, key.Id); err == nil {
		t.Error("the key row of a deleted owner survived")
	}
	if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", s)
	}
}
