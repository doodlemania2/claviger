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
