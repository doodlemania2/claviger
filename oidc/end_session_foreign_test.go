package oidc_test

import (
	"net/http"
	"testing"
)

// The sid of an ID token ends a session only when the token's account owns it.
func TestEndSessionWithAHintNamingAnotherAccountsSessionLeavesIt(t *testing.T) {
	e := newEnv(t)
	a, _ := e.createClient(map[string]any{"public": true, "firstParty": true})

	tok := e.mustExchange(a, "", e.browser().login(a, authOpts{}))
	sid := e.sidOf(tok)
	forged := e.resign(tok["id_token"].(string), func(c map[string]any) { c["sub"] = "someoneelse0000" })

	if rec := postHint(e.browser(), forged); rec.Code != http.StatusFound {
		t.Fatalf("end_session: %d %s", rec.Code, rec.Body.String())
	}

	if !e.alive(sid) {
		t.Fatal("a session of another account was ended")
	}

	if rec := postHint(e.browser(), tok["id_token"].(string)); rec.Code != http.StatusFound || e.alive(sid) {
		t.Fatalf("the owner's own token must end it: %d", rec.Code)
	}
}
