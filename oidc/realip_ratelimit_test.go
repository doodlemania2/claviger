package oidc_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// These tests pin what a client-supplied X-Forwarded-For does to the per-IP failed-client-authentication
// budget, which is keyed on RequestEvent.RealIP (U1, TDP-1047). They document the contract the deployment
// must meet: the app trusts the configured header from any peer, so it is only safe when every request passes
// through a proxy that appends the real peer address on the right, with "Use leftmost IP" off.

const attackerPeer = "203.0.113.50"

// failIntrospect sends n wrong-secret introspection requests from the TCP peer attackerPeer. forge returns
// the X-Forwarded-For value for attempt i ("" sends none). It returns how many requests were refused with 429.
func failIntrospect(e *env, clientID string, n int, forge func(i int) string) int {
	e.t.Helper()

	refused := 0

	for i := 0; i < n; i++ {
		h := map[string]string{
			"Content-Type":  "application/x-www-form-urlencoded",
			"Authorization": "Basic " + basic(clientID, "wrong-secret"),
		}
		if v := forge(i); v != "" {
			h["X-Forwarded-For"] = v
		}

		b := e.browserAt(attackerPeer)

		rec := b.do("POST", "/oidc/oauth/introspect", h, strings.NewReader("token=abc"))

		switch rec.Code {
		case http.StatusTooManyRequests:
			refused++
		case http.StatusUnauthorized:
		default:
			e.t.Fatalf("attempt %d: unexpected status %d", i, rec.Code)
		}
	}

	return refused
}

func forgedOnly(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }

// a proxy that appends the peer it saw to whatever the client sent
func forgedThenAppended(i int) string { return fmt.Sprintf("198.51.100.%d, %s", i+1, attackerPeer) }

func TestForgedForwardedForIgnoredWithoutTrustedProxyHeaders(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true})

	// the shipped default: no headers trusted, so the key is the TCP peer and the forgery changes nothing
	if refused := failIntrospect(e, clientID, 15, forgedOnly); refused == 0 {
		t.Fatal("with no trusted proxy headers a forged X-Forwarded-For must not reset the budget")
	}
}

func TestForgedPrefixIsHarmlessWhenTheProxyAppendsAndLeftmostIsOff(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true})

	e.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	e.app.Settings().TrustedProxy.UseLeftmostIP = false

	// the rightmost entry is the one the proxy appended: the real peer, whatever the client put in front
	if refused := failIntrospect(e, clientID, 15, forgedThenAppended); refused == 0 {
		t.Fatal("rightmost mode must key on the address the proxy appended, not on the forged prefix")
	}
}

func TestLeftmostModeLetsAClientPickItsOwnKeyWhenTheProxyAppends(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true})

	e.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	e.app.Settings().TrustedProxy.UseLeftmostIP = true

	// Known exposure, documented in deploy/kubernetes/README.md: "Use leftmost IP" takes the first entry, which
	// a proxy that appends to the client's header leaves under the client's control. Every attempt gets a fresh
	// key, so the budget never fills. Only turn leftmost on when the outermost proxy OVERWRITES the header.
	if refused := failIntrospect(e, clientID, 40, forgedThenAppended); refused != 0 {
		t.Fatalf("expected the forged leftmost entry to defeat the budget, got %d refusals", refused)
	}
}

func TestTrustedHeaderWithADirectlyReachableAppIsSpoofable(t *testing.T) {
	e := newEnv(t)
	clientID, _ := e.createClient(map[string]any{"firstParty": true})

	e.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	e.app.Settings().TrustedProxy.UseLeftmostIP = false

	// no proxy in the path (the app port is reachable directly): the forged value is the only entry
	if refused := failIntrospect(e, clientID, 40, forgedOnly); refused != 0 {
		t.Fatalf("expected a directly reachable app to trust the forged header, got %d refusals", refused)
	}
}
