package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// A verified address owns an account only where its owner can get in with it;
// single sign-on counts for the verified domains of an enabled connection.
func TestA2ProvedEmailBySingleSignOn(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "owner@corp.test")
	u.SetVerified(true)
	col := u.Collection()
	col.PasswordAuth.Enabled, col.OTP.Enabled, col.OAuth2.Enabled, col.WebAuthn.Enabled = false, false, false, false

	owned := func() bool {
		t.Helper()

		ok, err := core.HasProvedEmail(app, u)
		if err != nil {
			t.Fatal(err)
		}

		return ok
	}

	if owned() {
		t.Fatal("no way in with the address")
	}

	org := tkSeed(t, app, core.CollectionNameOrgs, map[string]any{"name": "Corp", "slug": "a2-corp"})
	conn := tkSeed(t, app, core.CollectionNameSSOConnections, map[string]any{"org": org.Id, "name": "IdP", "type": "oidc", "enabled": false})
	tkSeed(t, app, core.CollectionNameSSODomains, map[string]any{
		"org": org.Id, "connection": conn.Id, "domain": "corp.test", "token": "t", "status": core.SSODomainVerified,
	})
	if owned() {
		t.Fatal("the connection is off")
	}

	conn.Set("enabled", true)
	if err := app.SaveNoValidate(conn); err != nil {
		t.Fatal(err)
	}
	if !owned() {
		t.Fatal("single sign-on is a way in")
	}
}
