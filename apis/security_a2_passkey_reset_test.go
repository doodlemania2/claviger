package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-3: the emailed passkey reset proves the address, so on an
// unverified account it is a takeover like the emailed password reset is.
func TestA2PasskeyResetTakesAnUnverifiedAccountOver(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	user, err := env.app.FindAuthRecordByEmail("users", ceremonyIdentity)
	if err != nil {
		t.Fatal(err)
	}
	user.SetVerified(false)
	user.SetPassword("squatterpass1")
	if err := env.app.Save(user); err != nil {
		t.Fatal(err)
	}

	key := mintAPIKey(t, env.app, user)

	link := core.NewExternalAuth(env.app)
	link.SetCollectionRef(user.Collection().Id)
	link.SetRecordRef(user.Id)
	link.SetProvider("microsoft")
	link.SetProviderId("squatter")
	if err := env.app.Save(link); err != nil {
		t.Fatal(err)
	}

	token, err := user.NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}

	status, begin := env.do(http.MethodPost, "/api/collections/users/confirm-passkey-reset/begin", map[string]any{"token": token}, "")
	if status != http.StatusOK {
		t.Fatalf("begin: %d %v", status, begin)
	}

	auth := newSoftAuthenticator(t, "example.com")
	finish := auth.attestation(t, challengeFrom(t, begin), ceremonyAppURL)
	finish["token"] = token
	finish["sessionToken"] = sessionTokenFrom(t, begin)
	finish["name"] = "owner"

	if status, body := env.do(http.MethodPost, "/api/collections/users/confirm-passkey-reset/finish", finish, ""); status != http.StatusCreated {
		t.Fatalf("finish: %d %v", status, body)
	}

	if status, _ := env.do(http.MethodPost, "/api/collections/users/auth-with-password",
		map[string]any{"identity": ceremonyIdentity, "password": "squatterpass1"}, ""); status == http.StatusOK {
		t.Error("the pre-registerer still signs in with the password they set")
	}

	requireKeyDead(t, env.app, key)

	fresh, _ := env.app.FindRecordById("users", user.Id)
	if !fresh.Verified() {
		t.Error("the proved address is still not verified")
	}
	if linked, _ := env.app.FindAllExternalAuthsByRecord(fresh); len(linked) != 0 {
		t.Errorf("%d OAuth2 link(s) of the pre-registerer survived", len(linked))
	}
	if n := passkeyCount(t, env.app, fresh); n != 1 {
		t.Errorf("passkeys = %d, want the owner's one", n)
	}
}
