package apis_test

import (
	"errors"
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

// banning an account revokes its keys, and lifting the ban does not bring them back
func TestBanRevokesTheKeysOfTheAccountForGood(t *testing.T) {
	t.Parallel()
	env := newSessionEnv(t)

	keyToken, key := env.mint("users", sessUserId, "*")
	su := env.mustLogin("_superusers", "test@example.com", "1234567890")

	status, body := env.do("POST", "/api/bans", `{"collection":"users","record":"`+sessUserId+`"}`, su)
	if status != http.StatusOK {
		t.Fatalf("ban: %d %s", status, body)
	}
	if !env.keyRevoked(key) {
		t.Fatal("a ban left the key alive")
	}

	bans, err := env.app.FindAllRecords(core.CollectionNameBans)
	if err != nil || len(bans) != 1 {
		t.Fatalf("expected one ban: %v %d", err, len(bans))
	}
	if s := env.status("DELETE", "/api/bans/"+bans[0].Id, "", su); s != http.StatusNoContent {
		t.Fatalf("unban: %d", s)
	}
	if !env.keyRevoked(key) {
		t.Error("lifting the ban restored the key")
	}
	if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
		t.Errorf("the key works again after the unban: %d", s)
	}
}

// the keys of a banned account are revoked even when the token key rotation fails,
// so they do not work again once the ban expires or is lifted
func TestBanRevokesTheKeysEvenWhenTheRotationFails(t *testing.T) {
	t.Parallel()
	env := newSessionEnv(t)

	keyToken, key := env.mint("users", sessUserId, "*")
	_, otherKey := env.mint("clients", env.firstId("clients"), "*")
	su := env.mustLogin("_superusers", "test@example.com", "1234567890")

	env.app.OnRecordUpdate("users").BindFunc(func(e *core.RecordEvent) error {
		return errors.New("forced rotation failure")
	})

	status, body := env.do("POST", "/api/bans", `{"collection":"users","record":"`+sessUserId+`"}`, su)
	if status != http.StatusOK {
		t.Fatalf("ban: %d %s", status, body)
	}
	if !env.keyRevoked(key) {
		t.Fatal("a failed rotation left the key of the banned account alive")
	}
	if env.keyRevoked(otherKey) {
		t.Error("the key of another account was revoked")
	}

	bans, err := env.app.FindAllRecords(core.CollectionNameBans)
	if err != nil || len(bans) != 1 {
		t.Fatalf("expected one ban: %v %d", err, len(bans))
	}
	if s := env.status("DELETE", "/api/bans/"+bans[0].Id, "", su); s != http.StatusNoContent {
		t.Fatalf("unban: %d", s)
	}
	if s := env.keyStatus(keyToken); s != http.StatusUnauthorized {
		t.Errorf("the key works again after the unban: %d", s)
	}
}

// the emailed passkey-reset link rotates the token key, which ends the keys
func TestPasskeyResetConfirmRevokesTheKeysOfTheAccount(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	makePasskeyOnly(t, env)

	// a verified account: the reset of an unverified one is a takeover, which
	// deletes the keys (TestA2PasskeyResetTakesAnUnverifiedAccountOver)
	user, err := env.app.FindRecordById("users", ceremonyUserID)
	if err != nil {
		t.Fatal(err)
	}
	user.SetVerified(true)
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	users, _ := env.app.FindCollectionByNameOrId("users")
	keys, _ := env.app.FindCollectionByNameOrId(core.CollectionNameAPIKeys)
	row := core.NewRecord(keys)
	row.Set("collectionRef", users.Id)
	row.Set("recordRef", ceremonyUserID)
	row.Set("name", "owned")
	row.Set("prefix", "resetpfx")
	row.Set("secretHash", "x")
	row.Set("scopes", []string{core.APIKeyScopeAll})
	if err := env.app.Save(row); err != nil {
		t.Fatal(err)
	}

	phone := newSoftAuthenticator(t, ceremonyRPID)
	if status, body := resetFinish(t, env, requestResetToken(t, env), phone, "phone"); status != http.StatusCreated {
		t.Fatalf("reset: %d %v", status, body)
	}

	if !mustFind(t, env.app, core.CollectionNameAPIKeys, row.Id).GetBool("revoked") {
		t.Error("a confirmed passkey reset left the key alive")
	}
}
