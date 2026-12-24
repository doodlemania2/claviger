package oidc_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// deletionPage opens the page of a started deletion and returns a call to it.
func deletionPage(e *env, started map[string]any) func(path string, more map[string]any) (int, map[string]any) {
	page, _ := url.Parse(started["url"].(string))
	b := e.browser()
	b.do("GET", page.RequestURI(), nil, nil)

	return func(path string, more map[string]any) (int, map[string]any) {
		body := map[string]any{"request": page.Query().Get("request")}
		for k, v := range more {
			body[k] = v
		}

		return b.json("POST", "/api/account-deletion/"+path, body, nil)
	}
}

func TestAccountDeletionTakesAnOpaqueToken(t *testing.T) {
	e := newEnv(t)
	id, _ := e.createClient(map[string]any{
		"public": true, "firstParty": true, "accessTokenType": "opaque", "accountDeletionUris": []string{deletionReturn},
	})
	token := accessToken(e, id)

	if strings.Count(token, ".") == 2 {
		t.Fatal("the token is signed, not opaque")
	}

	if status, out := startDeletion(e, token, deletionReturn); status != 200 || out["status_token"] == nil {
		t.Fatalf("start: %d %v", status, out)
	}

	if status, _ := startDeletion(e, token[:len(token)-4]+"AAAA", deletionReturn); status != 401 {
		t.Fatalf("a changed token: %d", status)
	}

	u := e.user()
	if _, err := core.RevokeSessions(e.app, u.Collection().Id, u.Id, "test", ""); err != nil {
		t.Fatal(err)
	}

	if status, _ := startDeletion(e, token, deletionReturn); status != 401 {
		t.Fatalf("a revoked token: %d", status)
	}
}

func TestAccountDeletionRejectsWhatItCannotRead(t *testing.T) {
	e := newEnv(t)
	token := accessToken(e, deletionClient(e, deletionReturn))

	for _, c := range []struct {
		path, auth string
		status     int
		code       string
	}{
		{"start", "Bearer " + token, 400, "invalid_request"},
		{"start", "Basic " + token, 401, "invalid_token"},
		{"start", token, 401, "invalid_token"},
		{"status", "", 400, "invalid_request"},
	} {
		res := e.browser().do("POST", "/oidc/account-deletion/"+c.path,
			map[string]string{"Content-Type": "application/json", "Authorization": c.auth}, strings.NewReader("{not json"))
		body := res.Body.String()

		if res.Code != c.status || !strings.Contains(body, `"`+c.code+`"`) || res.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, token) {
			t.Errorf("%s %.8s: %d %s", c.path, c.auth, res.Code, body)
		}

		if asks := strings.Contains(res.Header().Get("WWW-Authenticate"), `error="invalid_token"`); asks != (c.status == http.StatusUnauthorized) {
			t.Errorf("%s %.8s: WWW-Authenticate %q", c.path, c.auth, res.Header().Get("WWW-Authenticate"))
		}
	}

	// the refusal of the deletion itself keeps its own code
	status, out := e.browser().json("POST", "/oidc/account-deletion/start",
		map[string]any{"return_url": deletionReturn, "state": strings.Repeat("x", 5000)}, map[string]string{"Authorization": "Bearer " + token})
	if status != 400 || out["error"] != "invalid_state" {
		t.Errorf("a huge state: %d %v", status, out)
	}

	// a client that was removed can no longer act for the person
	if _, err := e.app.NonconcurrentDB().Delete(core.CollectionNameOAuthClients, dbx.NewExp("1=1")).Execute(); err != nil {
		t.Fatal(err)
	}

	if status, out := startDeletion(e, token, deletionReturn); status != 401 {
		t.Errorf("a removed client: %d %v", status, out)
	}
}

func TestAccountDeletionStatusSaysWhenAndWhy(t *testing.T) {
	e := newEnv(t)
	token := accessToken(e, deletionClient(e, deletionReturn))
	u := e.user()

	// proved, and then the address is gone: the confirmation has nowhere to go
	_, started := startDeletion(e, token, deletionReturn)
	call := deletionPage(e, started)

	if status, st := call("password", map[string]any{"password": testPass}); status != 200 {
		t.Fatalf("password: %d %v", status, st)
	}

	email := u.Email()
	setEmail := func(v string) {
		t.Helper()

		if _, err := e.app.NonconcurrentDB().Update("users", dbx.Params{"email": v}, dbx.HashExp{"id": u.Id}).Execute(); err != nil {
			t.Fatal(err)
		}
	}
	setEmail("")
	call("confirm", nil)

	if _, st := deletionStatus(e, started["status_token"]); st["status"] != "failed" || st["code"] != core.ErasureCodeNoEmail || st["at"] != nil {
		t.Fatalf("status %v", st)
	}

	setEmail(email)

	// a waiting period says when it ends
	e.app.Settings().Erasure.Collections = map[string]core.ErasurePolicy{"users": {WaitDays: 7}}
	if err := e.app.Save(e.app.Settings()); err != nil {
		t.Fatal(err)
	}

	_, started = startDeletion(e, token, deletionReturn)
	call = deletionPage(e, started)
	call("password", map[string]any{"password": testPass})
	call("confirm", nil)

	_, st := deletionStatus(e, started["status_token"])
	at, err := time.Parse(time.RFC3339, st["at"].(string))

	if left := time.Until(at); err != nil || st["status"] != "scheduled" || st["code"] != nil || left < 6*24*time.Hour || left > 7*24*time.Hour {
		t.Fatalf("status %v, %s left", st, left)
	}

	// and no second deletion can start meanwhile
	if status, _ := startDeletion(e, token, deletionReturn); status == 200 {
		t.Fatal("a locked account started another deletion")
	}
}
