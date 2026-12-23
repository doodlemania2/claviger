package oidc_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Deleting an account with nothing but an access token of this provider
// (docs/specs/erasure-provider-proof.md). The proofs of the page are tested in
// package apis; here the person uses the password.

const deletionReturn = "app.example:/account-deleted"

func deletionClient(e *env, uris ...string) string {
	body := map[string]any{"public": true, "firstParty": true}
	if len(uris) > 0 {
		body["accountDeletionUris"] = uris
	}

	id, _ := e.createClient(body)

	return id
}

func accessToken(e *env, clientID string) string {
	return e.mustExchange(clientID, "", e.browser().login(clientID, authOpts{}))["access_token"].(string)
}

func startDeletion(e *env, token, returnURL string) (int, map[string]any) {
	return e.browser().json("POST", "/oidc/account-deletion/start",
		map[string]any{"return_url": returnURL, "state": "xyz"}, map[string]string{"Authorization": "Bearer " + token})
}

func deletionStatus(e *env, token any) (int, map[string]any) {
	return e.browser().json("POST", "/oidc/account-deletion/status", map[string]any{"status_token": token}, nil)
}

func TestAccountDeletionFromAnAccessToken(t *testing.T) {
	e := newEnv(t)
	zero := 0
	e.app.Settings().Erasure.GraceDays = &zero
	if err := e.app.Save(e.app.Settings()); err != nil {
		t.Fatal(err)
	}

	clientID := deletionClient(e, deletionReturn, "https://app.example.net/account/deleted")
	token := accessToken(e, clientID)

	code, out := startDeletion(e, token, deletionReturn)
	if code != 200 || out["expires_in"] != float64(900) {
		t.Fatalf("start: %d %v", code, out)
	}

	page, _ := url.Parse(out["url"].(string))
	if !strings.HasPrefix(out["url"].(string), appURL+"/account/delete?request=") || strings.Contains(out["url"].(string), token) {
		t.Fatalf("url %v", out["url"])
	}

	if code, st := deletionStatus(e, out["status_token"]); code != 200 || st["status"] != "waiting" {
		t.Fatalf("status %d %v", code, st)
	}

	ref := page.Query().Get("request")
	b := e.browser()
	b.do("GET", page.RequestURI(), nil, nil)

	if code, st := b.json("POST", "/api/account-deletion/password", map[string]any{"request": ref, "password": testPass}, nil); code != 200 || st["step"] != "confirm" {
		t.Fatalf("password: %d %v", code, st)
	}

	code, done := b.json("POST", "/api/account-deletion/confirm", map[string]any{"request": ref}, nil)
	if code != 200 || done["url"] != deletionReturn+"?result=pending&state=xyz" {
		t.Fatalf("confirm: %d %v", code, done)
	}

	if _, st := deletionStatus(e, out["status_token"]); st["status"] != "confirm_email" {
		t.Fatalf("status %v", st)
	}

	// the request knows which app asked
	reqs, err := e.app.FindAllRecords(core.CollectionNameDataRequests)
	if err != nil || len(reqs) == 0 {
		t.Fatal(err)
	}

	meta := map[string]any{}
	_ = reqs[len(reqs)-1].UnmarshalJSONField("meta", &meta)

	if meta["client"] != clientID || meta["proof"] != "password" {
		t.Fatalf("meta %v", meta)
	}
}

func TestAccountDeletionStartRefusals(t *testing.T) {
	e := newEnv(t)
	with := deletionClient(e, deletionReturn)
	without := deletionClient(e)
	token := accessToken(e, with)

	for name, c := range map[string]struct {
		token, returnURL string
		status           int
		code             string
	}{
		"no token":                       {"", deletionReturn, 401, "invalid_token"},
		"garbage":                        {"x.y.z", deletionReturn, 401, "invalid_token"},
		"a client that registered none":  {accessToken(e, without), deletionReturn, 403, "unauthorized_client"},
		"an address that is not listed":  {token, "app.example:/account-deleted/x", 400, "invalid_return_url"},
		"a sign-in redirect URI":         {token, redirectURI, 400, "invalid_return_url"},
		"no address":                     {token, "", 400, "invalid_return_url"},
		"a listed address with a suffix": {token, deletionReturn + "?a=b", 400, "invalid_return_url"},
	} {
		if status, out := startDeletion(e, c.token, c.returnURL); status != c.status || out["error"] != c.code {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}

	// the ID token is no access token
	idToken := e.mustExchange(with, "", e.browser().login(with, authOpts{}))["id_token"].(string)
	if status, _ := startDeletion(e, idToken, deletionReturn); status != 401 {
		t.Errorf("an ID token was accepted: %d", status)
	}

	// a signed out person's token is still a valid JWT, but not here
	u := e.user()
	if _, err := core.RevokeSessions(e.app, u.Collection().Id, u.Id, "test", ""); err != nil {
		t.Fatal(err)
	}

	if status, _ := startDeletion(e, token, deletionReturn); status != 401 {
		t.Errorf("a token of a revoked session was accepted: %d", status)
	}

	if status, out := deletionStatus(e, "0123456789012345678901234567890123456789"); status != 404 || out["error"] != "unknown_status_token" {
		t.Errorf("an unknown status token: %d %v", status, out)
	}
}

func TestAccountDeletionURIsAreValidated(t *testing.T) {
	e := newEnv(t)

	for uri, want := range map[string]int{
		"https://app.example.net/done": 200, "app.example:/done": 200, "http://localhost:3000/done": 200,
		"http://app.example.net/done": 400, "javascript:alert(1)": 400, "https://app.example.net/#x": 400, "https://*.example.net/": 400,
	} {
		status, _ := e.browser().json("POST", "/api/oidc/clients", map[string]any{
			"name": "n", "authCollection": "users", "public": true, "redirectUris": []string{redirectURI}, "accountDeletionUris": []string{uri},
		}, map[string]string{"Authorization": e.super})
		if status != want {
			t.Errorf("%s: %d, want %d", uri, status, want)
		}
	}
}
