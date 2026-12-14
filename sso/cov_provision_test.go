package sso_test

import (
	"context"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tests"
)

// ProvisionLogin links an existing account by a verified email. An account whose
// own email was never verified is taken over for the person the provider
// vouched for; one that was verified is only linked (TDP-1047).

const (
	covOrg    = "covorg0000000aa"
	covConn   = "covconn00000aaa"
	covDomain = "example.org"
)

type covEnv struct {
	app  *tests.TestApp
	conn *sso.Connection
}

func newCovEnv(t *testing.T) *covEnv {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)

	orgs, err := app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	if err != nil {
		t.Fatal(err)
	}

	org := core.NewRecord(orgs)
	org.Id = covOrg
	org.Set("name", "Cov Org")
	org.Set("slug", "cov-org")
	if err := app.Save(org); err != nil {
		t.Fatal(err)
	}

	domains, err := app.FindCollectionByNameOrId(core.CollectionNameSSODomains)
	if err != nil {
		t.Fatal(err)
	}

	dom := core.NewRecord(domains)
	dom.Set("org", covOrg)
	dom.Set("connection", covConn)
	dom.Set("domain", covDomain)
	dom.Set("status", "verified")
	dom.Set("token", "tok")
	if err := app.SaveNoValidate(dom); err != nil {
		t.Fatal(err)
	}

	return &covEnv{app: app, conn: &sso.Connection{Id: covConn, OrgId: covOrg, Name: "Cov", Type: "oidc", Enabled: true}}
}

func (env *covEnv) seedUser(t *testing.T, email string, verified bool) *core.Record {
	t.Helper()

	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	u.SetEmail(email)
	u.SetPassword("squatterpass1")
	u.SetVerified(verified)
	if err := env.app.Save(u); err != nil {
		t.Fatal(err)
	}

	return u
}

func (env *covEnv) seedPasskey(t *testing.T, u *core.Record) {
	t.Helper()

	wc := core.NewWebAuthnCredential(env.app)
	wc.SetCollectionRef(u.Collection().Id)
	wc.SetRecordRef(u.Id)
	wc.SetCredentialId("squatter-credential")
	wc.SetPublicKey("squatter-public-key")
	if err := env.app.Save(wc); err != nil {
		t.Fatal(err)
	}
}

func (env *covEnv) passkeys(t *testing.T, u *core.Record) int {
	t.Helper()

	rows, err := env.app.FindAllRecords(core.CollectionNameWebAuthnCredentials)
	if err != nil {
		t.Fatal(err)
	}

	n := 0
	for _, r := range rows {
		if r.GetString("recordRef") == u.Id {
			n++
		}
	}

	return n
}

func (env *covEnv) login(email string) (*sso.Outcome, error) {
	return sso.ProvisionLogin(env.app, context.Background(), "203.0.113.9", env.conn,
		&sso.Identity{Subject: "sub-" + email, Email: email, EmailVerified: true})
}

func TestProvisionLoginTakesOverAnUnverifiedAccount(t *testing.T) {
	t.Parallel()

	env := newCovEnv(t)
	u := env.seedUser(t, "squat@"+covDomain, false)
	env.seedPasskey(t, u)
	oldKey := u.TokenKey()

	out, err := env.login("squat@" + covDomain)
	if err != nil {
		t.Fatal(err)
	}

	if !out.Linked || out.Created || out.Member == nil {
		t.Fatalf("outcome %+v", out)
	}

	fresh, _ := env.app.FindRecordById("users", u.Id)
	if !fresh.Verified() || fresh.ValidatePassword("squatterpass1") || fresh.TokenKey() == oldKey {
		t.Fatalf("the account was not taken over: verified %v, old password valid %v", fresh.Verified(), fresh.ValidatePassword("squatterpass1"))
	}

	if n := env.passkeys(t, u); n != 0 {
		t.Fatalf("%d passkey(s) of the pre-registerer survived", n)
	}
}

func TestProvisionLoginLeavesAVerifiedAccountAlone(t *testing.T) {
	t.Parallel()

	env := newCovEnv(t)
	u := env.seedUser(t, "owner@"+covDomain, true)
	env.seedPasskey(t, u)
	oldKey := u.TokenKey()

	out, err := env.login("owner@" + covDomain)
	if err != nil {
		t.Fatal(err)
	}

	if !out.Linked {
		t.Fatalf("outcome %+v", out)
	}

	fresh, _ := env.app.FindRecordById("users", u.Id)
	if !fresh.ValidatePassword("squatterpass1") || fresh.TokenKey() != oldKey {
		t.Fatal("a verified account lost its password or sessions to a link")
	}

	if n := env.passkeys(t, u); n != 1 {
		t.Fatalf("the verified owner's passkeys: %d, want 1", n)
	}
}

func TestProvisionLoginTakeoverFailuresRefuseTheSignIn(t *testing.T) {
	t.Parallel()

	t.Run("the account cannot be saved", func(t *testing.T) {
		t.Parallel()

		env := newCovEnv(t)
		u := env.seedUser(t, "squat@"+covDomain, false)
		tests.BlockWrites(t, env.app, "cov_sso_save", "users", "UPDATE", "")

		if _, err := env.login("squat@" + covDomain); err == nil {
			t.Fatal("a takeover that could not be saved signed the person in")
		}

		fresh, _ := env.app.FindRecordById("users", u.Id)
		if fresh.Verified() || !fresh.ValidatePassword("squatterpass1") {
			t.Fatal("a failed takeover left a partial change")
		}
	})

	t.Run("the pre-registerer's passkey cannot be deleted", func(t *testing.T) {
		t.Parallel()

		env := newCovEnv(t)
		u := env.seedUser(t, "squat@"+covDomain, false)
		env.seedPasskey(t, u)
		tests.BlockWrites(t, env.app, "cov_sso_passkeys", core.CollectionNameWebAuthnCredentials, "DELETE", "")

		if _, err := env.login("squat@" + covDomain); err == nil {
			t.Fatal("a takeover that could not clean up signed the person in")
		}

		fresh, _ := env.app.FindRecordById("users", u.Id)
		if fresh.Verified() || !fresh.ValidatePassword("squatterpass1") {
			t.Fatal("the transaction did not roll back the takeover")
		}
	})
}
