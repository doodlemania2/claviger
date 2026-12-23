package apis_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-12 follow-up: where a text message is the only way in, an
// imported account with a verified address and an unconfirmed number must stay
// reachable for the holder of the number.
func TestA2TextOnlyImportedAccountStaysReachable(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		setup     func(col *core.Collection)
		reachable bool
	}{
		"text only": {func(*core.Collection) {}, true},
		"password":  {func(c *core.Collection) { c.PasswordAuth.Enabled = true }, false},
		"email code": {func(c *core.Collection) {
			c.OTP.Enabled, c.OTP.Duration, c.OTP.Length = true, 300, 8
		}, false},
		"passkeys": {func(c *core.Collection) { c.WebAuthn.Enabled = true }, false},
		"provider": {func(c *core.Collection) {
			c.OAuth2.Enabled = true
			c.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: "google", ClientId: "1", ClientSecret: "2"}}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := newSMSEnv(t, true)
			tc.setup(env.col)
			orgMust(t, env.app.Save(env.col))

			r := env.addBidderWithEmail(a2AttackerPhone, a2VictimEmail)
			r.SetVerified(true)
			orgMust(t, env.app.Save(r))

			if got := a2AttackerSMSSignIn(env, r.Id); got != tc.reachable {
				t.Errorf("a code on the number signs in to the account: %v, want %v", got, tc.reachable)
			}

			fresh, err := env.app.FindRecordById(env.col, r.Id)
			orgMust(t, err)
			if (fresh.GetString("phone") != "") != tc.reachable {
				t.Errorf("phone %q", fresh.GetString("phone"))
			}
		})
	}
}
