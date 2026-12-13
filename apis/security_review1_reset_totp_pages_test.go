package apis_test

import (
	"strings"
	"testing"
)

// Review 1: the hosted recovery page and the admin UI reset page must be able
// to send the totpCode the confirm-passkey-reset begin step now needs.
func TestRecoveryPageSendsTOTPCode(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	_, page := env.get("/recovery")
	for _, want := range []string{`id="totpCode"`, `autocomplete="one-time-code"`} {
		if !strings.Contains(page, want) {
			t.Errorf("recovery page lacks %q", want)
		}
	}

	_, js := env.get("/orgs/assets/recovery.js")
	for _, want := range []string{"totpCode", "#totpCode"} {
		if !strings.Contains(js, want) {
			t.Errorf("recovery.js lacks %q", want)
		}
	}
}

// Review 5: the passkeys page and the vault page ask for the password and the
// TOTP code in a masked inline form, never with window.prompt.
func TestProofFormsAreMaskedInlineForms(t *testing.T) {
	t.Parallel()

	env := newRecoveryEnv(t)

	for _, asset := range []string{"/passkeys/assets/passkeys-page.js", "/orgs/assets/vault.js"} {
		res, js := env.get(asset)
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", asset, res.StatusCode)
		}

		for _, want := range []string{`"password"`, "current-password", "one-time-code", "totpCode"} {
			if !strings.Contains(js, want) {
				t.Errorf("%s lacks %q", asset, want)
			}
		}
	}

	// the only prompt() left on the passkeys page names a passkey; the secrets never go through one
	_, page := env.get("/passkeys/assets/passkeys-page.js")
	if strings.Contains(page, "prompt(data[field]") || strings.Contains(page, "prompt(data[") {
		t.Error("passkeys-page.js still asks for a secret with window.prompt")
	}
}
