package apis_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// L4: the generic records API must not delete passkeys without the fresh
// passkey the dedicated route requires.
func TestGenericRecordsDeleteOfPasskeyNeedsFreshPasskey(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	credID := registerPasskey(t, env, newSoftAuthenticator(t, "example.com"), "laptop")
	url := "/api/collections/" + core.CollectionNameWebAuthnCredentials + "/records/" + credID

	if s, b := env.do(http.MethodDelete, url, nil, ceremonyUserToken); s != http.StatusForbidden {
		t.Fatalf("plain session: expected 403, got %d (%v)", s, b)
	}
	if _, err := env.app.FindRecordById(core.CollectionNameWebAuthnCredentials, credID); err != nil {
		t.Fatalf("the credential row must survive: %v", err)
	}

	// the same through the batch API is refused too
	if s, b := env.do(http.MethodPost, "/api/batch", map[string]any{
		"requests": []map[string]any{{"method": "DELETE", "url": "/api/collections/" + core.CollectionNameWebAuthnCredentials + "/records/" + credID}},
	}, ceremonyUserToken); s == http.StatusOK || s == http.StatusNoContent {
		t.Fatalf("batch: expected a refusal, got %d (%v)", s, b)
	}
	if _, err := env.app.FindRecordById(core.CollectionNameWebAuthnCredentials, credID); err != nil {
		t.Fatalf("the credential row must survive batch: %v", err)
	}

	// a fresh passkey assertion may delete it
	if s, b := env.do(http.MethodDelete, url, nil, userTokenAt(t, env, time.Now())); s != http.StatusNoContent {
		t.Fatalf("fresh passkey: expected 204, got %d (%v)", s, b)
	}
}
