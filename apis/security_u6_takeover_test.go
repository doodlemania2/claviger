package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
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

	seedTOTP(t, env.app, r)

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
	// a normal auth response, not a demand for the second factor the
	// pre-creator enrolled
	if status, b := env.verify(otpId, code); status != http.StatusOK || b["token"] == nil {
		t.Fatalf("victim sign-in: %d %v", status, b)
	}
	requireTOTPGone(t, env.app, r)

	for _, c := range []string{core.CollectionNameExternalAuths, core.CollectionNameWebAuthnCredentials, core.CollectionNameAPIKeys} {
		if n := env.countRows(c, r.Id); n != 0 {
			t.Fatalf("%d %s row(s) of the pre-creator survived", n, c)
		}
	}

	if status, _ := env.do(http.MethodGet, "/api/collections/bidders/records/"+r.Id, nil, key); status == http.StatusOK {
		t.Fatal("the pre-creator's API key still works")
	}
}

// An owner who proved a number once and later changes it is not a pre-creator:
// signing in on the new number keeps the password and the email.
func TestSMSOTPOwnerWhoChangedTheNumberIsNotWiped(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)
	own := "id = @request.auth.id"
	env.col.PasswordAuth.Enabled = true
	env.col.UpdateRule = &own
	env.col.ViewRule = &own
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}

	// signs up by code: the number is proved
	_, body := env.request("+12125550104")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	status, body := env.verify(otpId, code)
	if status != http.StatusOK {
		t.Fatalf("sign-up: %d %v", status, body)
	}
	id := body["record"].(map[string]any)["id"].(string)

	r, _ := env.app.FindRecordById(env.col, id)
	r.SetEmail("owner@example.test")
	r.SetPassword("1234567890")
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}

	// the number changes on the server (the owner cannot do it through the API,
	// see TestSMSOTPPhoneIsLockedForTheOwner); the verified flag goes false
	r, _ = env.app.FindRecordById(env.col, id)
	r.Set("phone", "+12125550105")
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}
	if r, _ = env.app.FindRecordById(env.col, id); r.GetBool("phoneVerified") {
		t.Fatal("setup: the flag survived the number change")
	}

	// signs in with a code on the new number
	_, body = env.request("+12125550105")
	otpId = body["otpId"].(string)
	_, code = env.waitText(2)
	if s, b := env.verify(otpId, code); s != http.StatusOK {
		t.Fatalf("sign-in on the new number: %d %v", s, b)
	}

	r, _ = env.app.FindRecordById(env.col, id)
	if r.Email() != "owner@example.test" || !r.ValidatePassword("1234567890") || !r.GetBool("phoneVerified") {
		t.Fatalf("the owner lost something: email %q, flag %v", r.Email(), r.GetBool("phoneVerified"))
	}
}

// When the takeover cannot be stored the sign-in fails: a 200 with a token
// whose key was refreshed in memory only would be a dead session.
func TestSMSOTPFirstProofThatCannotBeStoredFailsTheSignIn(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidderWithEmail("+12125550106", "attacker@example.test")

	_, body := env.request("+12125550106")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	release := tests.BlockWrites(t, env.app, "u6_block_bidders", "bidders", "UPDATE", "")
	status, body := env.verify(otpId, code)
	release()

	if status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("expected a failed sign-in, got %d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "attacker@example.test" || fresh.GetBool("phoneVerified") {
		t.Fatal("a failed takeover left a partial change")
	}
}

// A manager who empties a proved number reopens the account to a first proof:
// the proof row goes with the number, or the owner could swap in another one.
func TestSMSOTPEmptyingTheNumberForgetsTheProof(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	_, body := env.request("+12125550111")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	status, body := env.verify(otpId, code)
	if status != http.StatusOK {
		t.Fatalf("sign-up: %d %v", status, body)
	}
	id := body["record"].(map[string]any)["id"].(string)

	r, _ := env.app.FindRecordById(env.col, id)
	if has, _ := core.HasSMSNumberProof(env.app, r); !has {
		t.Fatal("setup: no proof row after the sign-up")
	}

	r.Set("phone", "")
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}

	r, _ = env.app.FindRecordById(env.col, id)
	if has, _ := core.HasSMSNumberProof(env.app, r); has {
		t.Fatal("the proof row survived the number being emptied")
	}
}

// The proof row is part of the takeover: when it cannot be written the first
// proof does not go through half done.
func TestSMSOTPFirstProofWithoutAWritableProofRowFailsTheSignIn(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidderWithEmail("+12125550112", "attacker@example.test")

	_, body := env.request("+12125550112")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	release := tests.BlockWrites(t, env.app, "u6_block_proofs", core.CollectionNameSMSOTPProofs, "INSERT", "")
	status, body := env.verify(otpId, code)
	release()

	if status != http.StatusBadRequest || body["token"] != nil {
		t.Fatalf("expected a failed sign-in, got %d %v", status, body)
	}

	fresh, _ := env.app.FindRecordById(env.col, r.Id)
	if fresh.Email() != "attacker@example.test" || fresh.GetBool("phoneVerified") || !fresh.ValidatePassword("1234567890") {
		t.Fatal("a failed first proof left a partial change")
	}
}

// The deletes of the takeover carry the audit actor like its save does.
func TestSMSOTPFirstProofDeletesAreAttributedInTheAuditLog(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	r := env.addBidderWithEmail("+12125550113", "attacker@example.test")
	seedPasskey(t, env.app, r, "attacker-credential-audit")

	_, body := env.request("+12125550113")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	if status, b := env.verify(otpId, code); status != http.StatusOK {
		t.Fatalf("sign-in: %d %v", status, b)
	}

	entries, err := env.app.FindRecordsByFilter(core.CollectionNameAuditLog,
		"targetCollection = '_webauthnCredentials' && action = 'delete'", "", 0, 0)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no audit entry for the deleted passkey: %v", err)
	}

	for _, e := range entries {
		if e.GetString("actorId") != r.Id {
			t.Fatalf("the delete is attributed to %q %q, want the account %s", e.GetString("actorType"), e.GetString("actorId"), r.Id)
		}
	}
}

// A save that fails (here: an invalid email) does not cost the account its
// proof row, even when the save empties the number.
func TestSMSOTPFailedSaveKeepsTheProofRow(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, true)

	_, body := env.request("+12125550115")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)
	status, body := env.verify(otpId, code)
	if status != http.StatusOK {
		t.Fatalf("sign-up: %d %v", status, body)
	}
	id := body["record"].(map[string]any)["id"].(string)

	r, _ := env.app.FindRecordById(env.col, id)
	r.Set("phone", "")
	r.Set("email", "not-an-email")
	if err := env.app.Save(r); err == nil {
		t.Fatal("setup: the invalid save succeeded")
	}

	r, _ = env.app.FindRecordById(env.col, id)
	if has, _ := core.HasSMSNumberProof(env.app, r); !has {
		t.Fatal("a failed save deleted the proof row")
	}
}
