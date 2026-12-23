package apis_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-11 follow-up: an unverified account WITHOUT an address
// that has the provider linked becomes verified and gets the provider's address.
// Whatever its pre-registerer set must not survive on that verified account.
func TestA2OAuth2EmptyEmailAccountIsCleanedOnce(t *testing.T) {
	env := newA2OAuth2Env(t, "test_a2_noaddress", "", false)
	env.profile.Email = "relay@privaterelay.appleid.com"

	link := core.NewExternalAuth(env.app)
	link.SetCollectionRef(env.user().Collection().Id)
	link.SetRecordRef(env.userId)
	link.SetProvider(env.provider)
	link.SetProviderId("owner_id")
	orgMust(t, env.app.Save(link))

	env.signIn(false, nil)

	user := env.user()
	if !user.Verified() || user.Email() != env.profile.Email {
		t.Fatalf("verified %v, email %q", user.Verified(), user.Email())
	}
	if lost := env.lost(); lost != "password, passkeys, TOTP, API keys, memberships" {
		t.Errorf("a verified account kept the pre-registerer's secrets, only lost [%s]", lost)
	}

	env.seed()
	env.signIn(false, nil)
	if lost := env.lost(); lost != "" {
		t.Errorf("the second sign-in lost [%s]", lost)
	}
}

// The owner of an account without an address who connects a provider while
// signed in loses nothing but the API keys, which every change of the address
// revokes (getting a first one included).
func TestA2OAuth2SignedInOwnerWithoutEmailKeepsTheirSignIn(t *testing.T) {
	env := newA2OAuth2Env(t, "test_a2_signedin", "", false)
	env.profile.Email = "relay@privaterelay.appleid.com"

	env.signIn(true, nil)

	if lost := env.lost(); lost != "API keys" {
		t.Errorf("lost [%s]", lost)
	}
	if user := env.user(); !user.Verified() || user.Email() != env.profile.Email {
		t.Errorf("verified %v, email %q", user.Verified(), user.Email())
	}
}
