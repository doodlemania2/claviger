package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func (env *smsEnv) countRows(collection, recordId string) int {
	env.t.Helper()

	rows, err := env.app.FindRecordsByFilter(collection, "recordRef = {:id}", "", 0, 0, map[string]any{"id": recordId})
	if err != nil {
		env.t.Fatal(err)
	}

	return len(rows)
}

// TDP-1047 U6: the first proof of a number takes the account back, and that
// includes every other credential the pre-creator attached to it.
func TestSMSOTPFirstProofRemovesLinkedCredentials(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidderWithEmail("+12125550103", "attacker@example.test")

	link := core.NewExternalAuth(env.app)
	link.SetCollectionRef(env.col.Id)
	link.SetRecordRef(r.Id)
	link.SetProvider("microsoft")
	link.SetProviderId("attacker-identity")
	if err := env.app.Save(link); err != nil {
		t.Fatal(err)
	}

	wc := core.NewWebAuthnCredential(env.app)
	wc.SetCollectionRef(env.col.Id)
	wc.SetRecordRef(r.Id)
	wc.SetCredentialId("attacker-credential")
	wc.SetPublicKey("attacker-public-key")
	if err := env.app.Save(wc); err != nil {
		t.Fatal(err)
	}

	key, prefix, hash, err := core.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := env.app.FindCollectionByNameOrId(core.CollectionNameAPIKeys)
	k := core.NewRecord(keys)
	k.Set("collectionRef", env.col.Id)
	k.Set("recordRef", r.Id)
	k.Set("name", "attacker")
	k.Set("prefix", prefix)
	k.Set("secretHash", hash)
	k.Set("scopes", []string{"*"})
	if err := env.app.Save(k); err != nil {
		t.Fatal(err)
	}

	for _, c := range []string{core.CollectionNameExternalAuths, core.CollectionNameWebAuthnCredentials, core.CollectionNameAPIKeys} {
		if env.countRows(c, r.Id) != 1 {
			t.Fatalf("setup: no %s row", c)
		}
	}

	_, body := env.request("+12125550103")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	if status, b := env.verify(otpId, code); status != http.StatusOK {
		t.Fatalf("victim sign-in: %d %v", status, b)
	}

	for _, c := range []string{core.CollectionNameExternalAuths, core.CollectionNameWebAuthnCredentials, core.CollectionNameAPIKeys} {
		if n := env.countRows(c, r.Id); n != 0 {
			t.Fatalf("%d %s row(s) of the pre-creator survived", n, c)
		}
	}

	if status, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+r.Id, nil, key); status == http.StatusOK {
		t.Fatal("the pre-creator's API key still works")
	}
}
