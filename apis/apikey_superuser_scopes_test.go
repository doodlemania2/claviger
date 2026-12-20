package apis_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Fork-local (key hardening): manage:<collection> and provision:<collection>
// can only be held by a key a superuser owns, at creation and at use.

func (env *apiKeyEnv) tokenFor(collection, id string) string {
	env.t.Helper()

	rec, err := env.app.FindRecordById(collection, id)
	if err != nil {
		env.t.Fatal(err)
	}
	token, err := rec.NewAuthToken()
	if err != nil {
		env.t.Fatal(err)
	}

	return token
}

func TestAPIKeyManageAndProvisionAreForSuperusersOnly(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)

	userToken := env.tokenFor("users", akUserId)
	superToken := env.tokenFor("_superusers", akSuperuserId)

	for _, scope := range []string{"manage:clients", "provision:clients"} {
		body := `{"name":"k","scopes":["` + scope + `"]}`

		if s, b := env.do("POST", "/api/apikeys", body, userToken); s != http.StatusBadRequest {
			t.Errorf("%s by an ordinary account: expected 400, got %d %s", scope, s, b)
		}
		if s, b := env.do("POST", "/api/apikeys", body, superToken); s != http.StatusOK {
			t.Errorf("%s by a superuser: expected 200, got %d %s", scope, s, b)
		}
	}

	// plain scopes stay open to everyone
	if s, b := env.do("POST", "/api/apikeys", `{"name":"k","scopes":["collection:users:read"]}`, userToken); s != http.StatusOK {
		t.Errorf("plain scope by an ordinary account: expected 200, got %d %s", s, b)
	}
}

func TestAPIKeyManageAndProvisionAreDeadForAnOrdinaryOwner(t *testing.T) {
	t.Parallel()
	env := newAPIKeyEnv(t)

	// open rules: only the scope check stands between an ordinary owner and the account
	open := ""
	clients, err := env.app.FindCollectionByNameOrId("clients")
	if err != nil {
		t.Fatal(err)
	}
	clients.CreateRule, clients.UpdateRule, clients.DeleteRule = &open, &open, &open
	if err := env.app.Save(clients); err != nil {
		t.Fatal(err)
	}

	// a victim to act on and an ordinary account to own a key, made by a real superuser key
	prov, _ := env.mint("_superusers", akSuperuserId, "provision:clients")
	made := func(email string) string {
		s, b := env.do("POST", "/api/collections/clients/records", `{"email":"`+email+`","password":"1234567890","passwordConfirm":"1234567890"}`, prov)
		if s != http.StatusOK {
			t.Fatalf("create: %d %s", s, b)
		}
		var created struct {
			Id string `json:"id"`
		}
		_ = json.Unmarshal([]byte(b), &created)
		return created.Id
	}
	victimId, ownerId := made("kid1@example.com"), made("owner@example.com")
	url := "/api/collections/clients/records/" + victimId

	scopes := []string{"provision:clients", "manage:clients", "collection:clients:read"}
	owners := map[string]string{}
	owners["users"], _ = env.mint("users", akUserId, scopes...)
	owners["clients"], _ = env.mint("clients", ownerId, scopes...)

	requests := []struct{ name, method, url, body string }{
		{"create", "POST", "/api/collections/clients/records", `{"email":"kid2@example.com","password":"1234567890","passwordConfirm":"1234567890"}`},
		{"set password", "PATCH", url, `{"password":"0987654321","passwordConfirm":"0987654321"}`},
		{"set email", "PATCH", url, `{"email":"moved@example.com"}`},
		{"delete", "DELETE", url, ``},
	}
	for owner, key := range owners {
		for _, r := range requests {
			if s, b := env.do(r.method, r.url, r.body, key); s != http.StatusForbidden {
				t.Errorf("%s-owned key, %s: expected 403, got %d %s", owner, r.name, s, b)
			}
		}
		// the scopes it keeps still work
		if s, b := env.do("GET", "/api/collections/clients/records", ``, key); s == http.StatusUnauthorized || strings.Contains(b, "invalid api key") {
			t.Errorf("%s-owned key must still authenticate: %d %s", owner, s, b)
		}
	}

	rec, err := env.app.FindRecordById("clients", victimId)
	if err != nil {
		t.Fatalf("a refused key deleted the account: %v", err)
	}
	if rec.Email() != "kid1@example.com" || !rec.ValidatePassword("1234567890") {
		t.Error("a refused key changed the account")
	}
	if _, err := env.app.FindFirstRecordByData("clients", "email", "kid2@example.com"); err == nil {
		t.Error("a refused key created an account")
	}

	// the same requests work for a superuser-owned key
	super, _ := env.mint("_superusers", akSuperuserId, scopes...)
	if s, b := env.do("PATCH", url, `{"password":"0987654321","passwordConfirm":"0987654321"}`, super); s != http.StatusOK {
		t.Errorf("superuser-owned key: expected 200, got %d %s", s, b)
	}
}
