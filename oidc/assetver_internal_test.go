package oidc

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// The served login.js imports the passkeys client by its versioned URL, and
// that URL is served immutable while the bare one keeps the short TTL.
func TestLoginJSImportsVersionedPasskeysClient(t *testing.T) {
	want := `from "` + apis.PasskeysClientURL() + `"`
	if !strings.Contains(loginJSServed, want) {
		t.Fatalf("served login.js does not import %s", want)
	}
	if strings.Contains(loginJSServed, `from "/api/passkeys-client.js"`) {
		t.Fatal("served login.js still imports the bare passkeys client URL")
	}
	if assetHashes["login.js"] != apis.AssetHash(loginJSServed) {
		t.Fatal("login.js hash is not over the served bytes")
	}
}

func TestAssetURLUnknownNamePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic for an unknown asset")
		}
	}()
	assetURL("nope.js")
}
