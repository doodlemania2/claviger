package core_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

func TestWebAuthnConfigRPIDValidate(t *testing.T) {
	t.Parallel()

	valid := []string{
		"", "fedhome.app", "staging.fedhome.app", "a-b.example.co.uk", "xn--bcher-kva.example", "1.example.com",
	}
	invalid := map[string]string{
		"uppercase":    "FedHome.app",
		"ip4":          "192.168.1.10",
		"ip6":          "[::1]",
		"scheme":       "https://fedhome.app",
		"port":         "fedhome.app:8443",
		"path":         "fedhome.app/login",
		"underscore":   "fed_home.app",
		"single label": "localhost",
		"trailing dot": "fedhome.app.",
		"leading dot":  ".fedhome.app",
		"empty label":  "fed..home.app",
		"hyphen edge":  "-fedhome.app",
		"space":        "fed home.app",
		"too long":     strings.Repeat("a", 64) + ".app",
		"too long all": strings.Repeat("abcdefghi.", 26) + "app",
	}

	for _, v := range valid {
		if err := (core.WebAuthnConfig{RPID: v}).Validate(); err != nil {
			t.Errorf("rpId %q should be valid: %v", v, err)
		}
	}
	for name, v := range invalid {
		if err := (core.WebAuthnConfig{RPID: v}).Validate(); err == nil {
			t.Errorf("%s: rpId %q should be rejected", name, v)
		}
	}
}

func TestWebAuthnConfigRPIDSerialization(t *testing.T) {
	t.Parallel()

	raw, err := json.Marshal(core.WebAuthnConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "rpId") {
		t.Fatalf("an empty rpId must be omitted: %s", raw)
	}

	raw, _ = json.Marshal(core.WebAuthnConfig{Enabled: true, RPID: "fedhome.app"})
	if !strings.Contains(string(raw), `"rpId":"fedhome.app"`) {
		t.Fatalf("expected rpId in %s", raw)
	}
}

func TestCollectionWebAuthnRPIDSaveRoundTrip(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.WebAuthn.Enabled = true

	users.WebAuthn.RPID = "FedHome.app"
	if err := app.Save(users); err == nil {
		t.Fatal("an uppercase rpId must be rejected on save")
	}

	users.WebAuthn.RPID = "fedhome.app"
	if err := app.Save(users); err != nil {
		t.Fatal(err)
	}

	reloaded, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.WebAuthn.RPID != "fedhome.app" {
		t.Fatalf("rpId not persisted, got %q", reloaded.WebAuthn.RPID)
	}
}

func TestWebAuthnCredentialRPIdAccessors(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	wc := core.NewWebAuthnCredential(app)
	if wc.RPId() != "" {
		t.Fatalf("a new credential has no rpId, got %q", wc.RPId())
	}
	wc.SetRPId("fedhome.app")
	if wc.RPId() != "fedhome.app" {
		t.Fatalf("got %q", wc.RPId())
	}
}
