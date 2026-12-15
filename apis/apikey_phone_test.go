package apis_test

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local: the "phone:<auth collection>" API key scope. A backend replaces
// the number of an account; the number is not trusted until a code proves it.

const (
	phoneOldNumber = "+12125550100"
	phoneNewNumber = "+12125550199"
)

// mintPhoneKey stores a key owned by the given record and returns its bearer token.
func (env *smsEnv) mintKey(ownerCollection, ownerId string, scopes ...string) string {
	env.t.Helper()

	key, prefix, hash, err := core.GenerateAPIKey()
	if err != nil {
		env.t.Fatal(err)
	}
	owners, err := env.app.FindCollectionByNameOrId(ownerCollection)
	if err != nil {
		env.t.Fatal(err)
	}
	keys, _ := env.app.FindCollectionByNameOrId(core.CollectionNameAPIKeys)
	row := core.NewRecord(keys)
	row.Set("collectionRef", owners.Id)
	row.Set("recordRef", ownerId)
	row.Set("name", "phone")
	row.Set("prefix", prefix)
	row.Set("secretHash", hash)
	row.Set("scopes", scopes)
	if err := env.app.Save(row); err != nil {
		env.t.Fatal(err)
	}

	return key
}

// verifiedBidder is an account whose number a code already proved.
func (env *smsEnv) verifiedBidder(phone string) (*core.Record, string) {
	env.t.Helper()

	r := core.NewRecord(env.col)
	r.Set("phone", phone)
	r.Set("phoneVerified", true)
	r.SetEmail("member@example.test")
	r.SetPassword("1234567890")
	if err := env.app.Save(r); err != nil {
		env.t.Fatal(err)
	}
	if err := core.RecordSMSNumberProof(env.app, r); err != nil {
		env.t.Fatal(err)
	}
	token, err := r.NewAuthToken()
	if err != nil {
		env.t.Fatal(err)
	}

	return r, token
}

// The update rule lets the users collection write, but there is no manage rule:
// the owner cannot change a locked number or the verified flag by itself.
func (env *smsEnv) allowUsersToUpdate() {
	env.t.Helper()

	rule := "@request.auth.collectionName = 'users'"
	env.col.UpdateRule = &rule
	if err := env.app.Save(env.col); err != nil {
		env.t.Fatal(err)
	}
}

func TestAPIKeyPhoneChange(t *testing.T) {
	t.Parallel()

	owners := []struct{ name, collection, id string }{
		{"superuser owner", "_superusers", akSuperuserId},
	}

	for _, o := range owners {
		t.Run(o.name, func(t *testing.T) {
			t.Parallel()

			env := newSMSEnv(t, false)
			env.allowUsersToUpdate()
			rec, oldToken := env.verifiedBidder(phoneOldNumber)
			key := env.mintKey(o.collection, o.id, "phone:bidders")
			url := "/api/collections/bidders/records/" + rec.Id

			status, body := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, key)
			if status != http.StatusNoContent {
				t.Fatalf("change: %d %v", status, body)
			}

			fresh, err := env.app.FindRecordById(env.col, rec.Id)
			if err != nil {
				t.Fatal(err)
			}
			if fresh.GetString("phone") != phoneNewNumber || fresh.GetBool("phoneVerified") {
				t.Fatalf("phone %q verified %v", fresh.GetString("phone"), fresh.GetBool("phoneVerified"))
			}
			if fresh.TokenKey() == rec.TokenKey() {
				t.Error("the token key was not rotated")
			}
			if _, err := env.app.FindAuthRecordByToken(oldToken, core.TokenTypeAuth); err == nil {
				t.Error("the old token still authenticates")
			}
			if _, err := env.app.FindFirstRecordByData(env.col, "phone", phoneOldNumber); err == nil {
				t.Error("the old number still finds the account")
			}

			// the audit entry names the key
			entries, _ := env.app.FindRecordsByFilter(core.CollectionNameAuditLog,
				"targetId={:id} && action='update'", "-created", 0, 0, map[string]any{"id": rec.Id})
			if len(entries) == 0 {
				t.Fatal("no audit entry for the change")
			}
			var meta map[string]any
			_ = entries[0].UnmarshalJSONField("meta", &meta)
			if meta["apiKeyId"] == nil || meta["apiKeyId"] == "" {
				t.Errorf("the audit entry does not name the key: %v", meta)
			}

			// the person proves the new number with a code: same account, nothing else lost
			_, req := env.request(phoneNewNumber)
			_, code := env.waitText(1)
			status, signIn := env.verify(req["otpId"].(string), code)
			if status != http.StatusOK {
				t.Fatalf("sign in on the new number: %d %v", status, signIn)
			}
			if r, _ := signIn["record"].(map[string]any); r["id"] != rec.Id {
				t.Fatalf("a different account signed in: %v", r)
			}
			after, _ := env.app.FindRecordById(env.col, rec.Id)
			if !after.GetBool("phoneVerified") || !after.ValidatePassword("1234567890") || after.Email() != "member@example.test" {
				t.Errorf("verified %v, the account lost its password or email", after.GetBool("phoneVerified"))
			}

			// the old number finds nobody: no code is sent to it, and no account is made (sign-up is off)
			// (the handler sends synchronously, so the count is final when the request returns)
			env.request(phoneOldNumber)
			if n := len(env.fake.messages()); n != 1 {
				t.Errorf("a code was sent to the old number: %d messages", n)
			}
		})
	}
}

func TestAPIKeyPhoneChangeIsRefused(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.allowUsersToUpdate()
	rec, _ := env.verifiedBidder(phoneOldNumber)
	other := env.addBidder("+12125550177")
	url := "/api/collections/bidders/records/" + rec.Id

	phoneKey := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	allKey := env.mintKey("_superusers", akSuperuserId, "*")
	manageKey := env.mintKey("_superusers", akSuperuserId, "manage:bidders")
	provKey := env.mintKey("_superusers", akSuperuserId, "provision:bidders")
	otherKey := env.mintKey("_superusers", akSuperuserId, "phone:users")

	phone := map[string]any{"phone": phoneNewNumber}

	denied := []struct {
		name, method, url, key string
		body                   any
	}{
		{"extra field", http.MethodPatch, url, phoneKey, map[string]any{"phone": phoneNewNumber, "email": "x@example.test"}},
		{"verified", http.MethodPatch, url, phoneKey, map[string]any{"phone": phoneNewNumber, "phoneVerified": true}},
		{"verified only", http.MethodPatch, url, phoneKey, map[string]any{"phoneVerified": true}},
		{"email only", http.MethodPatch, url, phoneKey, map[string]any{"email": "x@example.test"}},
		{"password", http.MethodPatch, url, phoneKey, map[string]any{"password": "0987654321", "passwordConfirm": "0987654321"}},
		{"token key", http.MethodPatch, url, phoneKey, map[string]any{"tokenKey": "x"}},
		{"empty phone", http.MethodPatch, url, phoneKey, map[string]any{"phone": ""}},
		{"blank phone", http.MethodPatch, url, phoneKey, map[string]any{"phone": "  "}},
		{"null phone", http.MethodPatch, url, phoneKey, map[string]any{"phone": nil}},
		{"number phone", http.MethodPatch, url, phoneKey, map[string]any{"phone": 12125550199}},
		{"another field name", http.MethodPatch, url, phoneKey, map[string]any{"phone2": phoneNewNumber}},
		{"empty body", http.MethodPatch, url, phoneKey, map[string]any{}},
		{"create", http.MethodPost, "/api/collections/bidders/records", phoneKey, phone},
		{"delete", http.MethodDelete, url, phoneKey, nil},
		{"put", http.MethodPut, url, phoneKey, phone},
		{"collection without smsOtp", http.MethodPatch, "/api/collections/users/records/" + akUserId, phoneKey, phone},
		{"key of another collection", http.MethodPatch, url, otherKey, phone},
		{"key without the scope", http.MethodPatch, url, manageKey, phone},
		{"provision key", http.MethodPatch, url, provKey, phone},
		{"* key", http.MethodPatch, url, allKey, phone},
		{"read", http.MethodGet, url, phoneKey, nil},
		{"list", http.MethodGet, "/api/collections/bidders/records", phoneKey, nil},
	}
	for _, c := range denied {
		if s, b := env.do(c.method, c.url, c.body, c.key); s != http.StatusForbidden {
			t.Errorf("%s: expected 403, got %d %v", c.name, s, b)
		}
	}

	// multipart
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("phone", phoneNewNumber)
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPatch, url, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", phoneKey)
	rr := httptest.NewRecorder()
	env.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("multipart: expected 403, got %d", rr.Code)
	}

	// nothing changed for any denied request
	fresh, _ := env.app.FindRecordById(env.col, rec.Id)
	if fresh.GetString("phone") != phoneOldNumber || !fresh.GetBool("phoneVerified") || fresh.TokenKey() != rec.TokenKey() || fresh.Email() != "member@example.test" {
		t.Errorf("a denied request changed the account: %q verified %v", fresh.GetString("phone"), fresh.GetBool("phoneVerified"))
	}

	// bad numbers are validation errors, not forbidden
	for _, bad := range []string{"212-555-0100", "12125550199", "+1212", "+442071234567", "abc"} {
		if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": bad}, phoneKey); s != http.StatusBadRequest {
			t.Errorf("number %q: expected 400, got %d %v", bad, s, b)
		}
	}

	// a number of another account: the same answer as the normal update path
	status, body := env.do(http.MethodPatch, url, map[string]any{"phone": other.GetString("phone")}, phoneKey)
	superStatus, superBody := env.do(http.MethodPatch, url, map[string]any{"phone": other.GetString("phone")}, env.superToken())
	if code := validationCode(body, "phone"); code != "validation_not_unique" || validationCode(superBody, "phone") != code {
		t.Errorf("duplicate number codes: key %q, superuser %q", code, validationCode(superBody, "phone"))
	}
	if status != superStatus || status != http.StatusBadRequest {
		t.Errorf("duplicate number: key %d %v, superuser %d %v", status, body, superStatus, superBody)
	}
	if fresh, _ := env.app.FindRecordById(env.col, rec.Id); fresh.GetString("phone") != phoneOldNumber {
		t.Error("the duplicate number was stored")
	}
}

// A collection without smsOtp (or without a phone field) cannot be changed with the scope.
func TestAPIKeyPhoneChangeNeedsSMSOTP(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	rec, _ := env.verifiedBidder(phoneOldNumber)
	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	url := "/api/collections/bidders/records/" + rec.Id

	env.col.SMSOTP.Enabled = false
	env.col.PasswordAuth.Enabled = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, key); s != http.StatusForbidden {
		t.Errorf("smsOtp disabled: expected 403, got %d %v", s, b)
	}

	// a plain auth collection with a field called phone
	plain := core.NewAuthCollection("plainphones")
	plain.Fields.Add(&core.TextField{Name: "phone"})
	plain.PasswordAuth.Enabled = true
	if err := env.app.Save(plain); err != nil {
		t.Fatal(err)
	}
	pr := core.NewRecord(plain)
	pr.SetEmail("plain@example.test")
	pr.SetRandomPassword()
	if err := env.app.Save(pr); err != nil {
		t.Fatal(err)
	}
	plainKey := env.mintKey("_superusers", akSuperuserId, "phone:plainphones")
	if s, b := env.do(http.MethodPatch, "/api/collections/plainphones/records/"+pr.Id, map[string]any{"phone": phoneNewNumber}, plainKey); s != http.StatusForbidden {
		t.Errorf("no smsOtp: expected 403, got %d %v", s, b)
	}
}

// The lock holds for everyone else: the account itself, with its own token or
// with a key of its own, still cannot change its number.
func TestAPIKeyPhoneScopeLeavesTheLockAlone(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	// the rule reaches the bidders themselves, so only the number lock stands in the way
	rule := "@request.auth.id != ''"
	env.col.UpdateRule = &rule
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.verifiedBidder(phoneOldNumber)
	url := "/api/collections/bidders/records/" + rec.Id

	own := env.tokenOf("bidders", rec.Id)
	status, body := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, own)
	if status != http.StatusBadRequest || validationCode(body, "phone") != "validation_sms_phone_locked" {
		t.Fatalf("the bidder's own token: expected the lock, got %d %v", status, body)
	}

	ownKey := env.mintKey("bidders", rec.Id, "phone:bidders", "collection:bidders:write")
	if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, ownKey); s != http.StatusForbidden {
		t.Fatalf("the bidder's own key: expected 403, got %d %v", s, b)
	}

	// a non-superuser's key, written by hand, is refused at use even with the phone alone
	userKey := env.mintKey("users", akUserId, "phone:bidders")
	if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, userKey); s != http.StatusForbidden {
		t.Errorf("a user-owned key: expected 403, got %d %v", s, b)
	}

	// the superuser's key: an extra field is refused; the phone alone is the one request
	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber, "phoneVerified": true}, key); s != http.StatusForbidden {
		t.Errorf("phone and verified: expected 403, got %d %v", s, b)
	}
	if fresh, _ := env.app.FindRecordById(env.col, rec.Id); fresh.GetString("phone") != phoneOldNumber {
		t.Fatal("the number changed before the allowed request")
	}
	if s, b := env.do(http.MethodPatch, url, map[string]any{"phone": phoneNewNumber}, key); s != http.StatusNoContent {
		t.Errorf("phone only: expected 204, got %d %v", s, b)
	}
}

// The scope is bound to its collection: a key for one smsOtp collection changes
// nothing in another one that has the same field.
func TestAPIKeyPhoneScopeIsBoundToItsCollection(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	second := core.NewAuthCollection("bidders2")
	second.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	second.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	second.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
	second.AddIndex("idx_bidders2_phone", true, "phone", "phone != ''")
	second.PasswordAuth.Enabled = false
	second.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}
	if err := env.app.Save(second); err != nil {
		t.Fatal(err)
	}
	r := core.NewRecord(second)
	r.Set("phone", "+12125550150")
	r.SetRandomPassword()
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}

	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	if s, b := env.do(http.MethodPatch, "/api/collections/bidders2/records/"+r.Id, map[string]any{"phone": phoneNewNumber}, key); s != http.StatusForbidden {
		t.Errorf("another smsOtp collection: expected 403, got %d %v", s, b)
	}
	if fresh, _ := env.app.FindRecordById(second, r.Id); fresh.GetString("phone") != "+12125550150" {
		t.Error("the other collection was changed")
	}
}

// A failing write leaves nothing behind. The account is verified by an operator
// (no proof row yet). The proof row is best effort and written outside the update
// (as for any manager's change), so it may remain; it only restates what the
// verified flag already says.
func TestAPIKeyPhoneChangeWriteFailure(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	rec := env.operatorVerifiedBidder(phoneOldNumber)
	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")

	release := tests.BlockWrites(t, env.app, "blockphone", "bidders", "UPDATE", "phone")
	defer release()

	if s, b := env.do(http.MethodPatch, "/api/collections/bidders/records/"+rec.Id, map[string]any{"phone": phoneNewNumber}, key); s == http.StatusOK {
		t.Fatalf("the change should fail: %v", b)
	}
	fresh, _ := env.app.FindRecordById(env.col, rec.Id)
	if fresh.GetString("phone") != phoneOldNumber || !fresh.GetBool("phoneVerified") || fresh.TokenKey() != rec.TokenKey() {
		t.Error("a failed change altered the account")
	}
}

// operatorVerifiedBidder is a verified account without a proof row.
func (env *smsEnv) operatorVerifiedBidder(phone string) *core.Record {
	env.t.Helper()

	r := core.NewRecord(env.col)
	r.Set("phone", phone)
	r.Set("phoneVerified", true)
	r.SetEmail("member@example.test")
	r.SetPassword("1234567890")
	if err := env.app.Save(r); err != nil {
		env.t.Fatal(err)
	}
	if has, _ := core.HasSMSNumberProof(env.app, r); has {
		env.t.Fatal("the fixture must have no proof row")
	}

	return r
}

func (env *smsEnv) tokenOf(collection, id string) string {
	env.t.Helper()

	r, err := env.app.FindRecordById(collection, id)
	if err != nil {
		env.t.Fatal(err)
	}
	token, err := r.NewAuthToken()
	if err != nil {
		env.t.Fatal(err)
	}

	return token
}

func (env *smsEnv) superToken() string { return env.tokenOf("_superusers", akSuperuserId) }
func (env *smsEnv) userToken() string  { return env.tokenOf("users", akUserId) }

// An account an operator marked verified has no proof row. The change must
// leave one (the model hook does, when it is the one clearing the flag), or the
// first code on the new number would read as a pre-created account and wipe the
// password, the email and the sessions.
func TestAPIKeyPhoneChangeKeepsTheProofOfAnOperatorVerifiedAccount(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	rec := env.operatorVerifiedBidder(phoneOldNumber)

	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	if s, b := env.do(http.MethodPatch, "/api/collections/bidders/records/"+rec.Id, map[string]any{"phone": phoneNewNumber}, key); s != http.StatusNoContent {
		t.Fatalf("change: %d %v", s, b)
	}

	_, req := env.request(phoneNewNumber)
	_, code := env.waitText(1)
	if s, b := env.verify(req["otpId"].(string), code); s != http.StatusOK {
		t.Fatalf("sign in: %d %v", s, b)
	}
	after, _ := env.app.FindRecordById(env.col, rec.Id)
	if !after.GetBool("phoneVerified") || !after.ValidatePassword("1234567890") || after.Email() != "member@example.test" {
		t.Errorf("the account was treated as pre-created: verified %v, email %q", after.GetBool("phoneVerified"), after.Email())
	}
}

// Only a superuser can hold a phone key, whatever the update rule of the
// collection lets the owner do: anyone else who passes the rule could mint one
// and take over accounts.
func TestAPIKeyPhoneScopeIsForSuperusersOnly(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	// the rule reaches every account, the bidders themselves included
	rule := "@request.auth.id != ''"
	env.col.UpdateRule = &rule
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.verifiedBidder(phoneOldNumber)
	other := env.addBidder("+12125550177")

	create := func(token string) int {
		s, _ := env.do(http.MethodPost, "/api/apikeys", map[string]any{"name": "p", "scopes": []string{"phone:bidders"}}, token)
		return s
	}

	// creation
	if s := create(env.tokenOf("bidders", rec.Id)); s != http.StatusBadRequest {
		t.Errorf("a bidder: expected 400, got %d", s)
	}
	if s := create(env.userToken()); s != http.StatusBadRequest {
		t.Errorf("a user of another collection: expected 400, got %d", s)
	}
	if s := create(env.superToken()); s != http.StatusOK {
		t.Errorf("a superuser: expected 200, got %d", s)
	}

	// use: rows written by hand for non-superusers are refused on every account
	for _, o := range []struct{ c, id string }{{"bidders", rec.Id}, {"users", akUserId}} {
		key := env.mintKey(o.c, o.id, "phone:bidders")
		for _, id := range []string{rec.Id, other.Id} {
			s, b := env.do(http.MethodPatch, "/api/collections/bidders/records/"+id, map[string]any{"phone": phoneNewNumber}, key)
			if s != http.StatusForbidden {
				t.Errorf("%s-owned key on %s: expected 403, got %d %v", o.c, id, s, b)
			}
		}
	}
	for _, id := range []string{rec.Id, other.Id} {
		if fresh, _ := env.app.FindRecordById(env.col, id); fresh.GetString("phone") == phoneNewNumber {
			t.Errorf("the number of %s was changed", id)
		}
	}

	// a superuser's key works, and the update rule does not matter for it
	env.col.UpdateRule = nil
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")
	if s, b := env.do(http.MethodPatch, "/api/collections/bidders/records/"+other.Id, map[string]any{"phone": "+12125550166"}, key); s != http.StatusNoContent {
		t.Errorf("superuser owner: expected 204, got %d %v", s, b)
	}
}

// Batch sub-requests never pass enforceKeyPatch, so the owner is checked again
// where the grant is given: a hand-written non-superuser "*" + phone key changes
// nothing in a batch, and a superuser's does what the route allows.
func TestAPIKeyPhoneInsideBatch(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.allowUsersToUpdate()
	env.app.Settings().Batch.Enabled = true
	if err := env.app.Save(env.app.Settings()); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.verifiedBidder(phoneOldNumber)

	batch := func(key string, body map[string]any) (int, map[string]any) {
		return env.do(http.MethodPost, "/api/batch", map[string]any{"requests": []map[string]any{{
			"method": "PATCH", "url": "/api/collections/bidders/records/" + rec.Id, "body": body,
		}}}, key)
	}

	userKey := env.mintKey("users", akUserId, "*", "phone:bidders")
	for _, body := range []map[string]any{
		{"phone": phoneNewNumber},
		{"phone": phoneNewNumber, "phoneVerified": true},
	} {
		s, b := batch(userKey, body)
		if fresh, _ := env.app.FindRecordById(env.col, rec.Id); fresh.GetString("phone") != phoneOldNumber || !fresh.GetBool("phoneVerified") {
			t.Errorf("a user-owned batch %v changed the account: %d %v", body, s, b)
		}
	}

	superKey := env.mintKey("_superusers", akSuperuserId, "*", "phone:bidders")
	if s, b := batch(superKey, map[string]any{"phone": phoneNewNumber}); s != http.StatusOK {
		t.Errorf("a superuser-owned batch with the phone alone: %d %v", s, b)
	}
	if fresh, _ := env.app.FindRecordById(env.col, rec.Id); fresh.GetString("phone") != phoneNewNumber || fresh.GetBool("phoneVerified") {
		t.Error("the batch did not change the number and clear the flag")
	}
}

// validationCode is data.<field>.code of an error body.
func validationCode(body map[string]any, field string) string {
	data, _ := body["data"].(map[string]any)
	f, _ := data[field].(map[string]any)
	code, _ := f["code"].(string)

	return code
}

// A phone key gets nothing back: 204 and no body, whatever the query asks to
// expand or select. An unchanged number is a no-op that touches nothing.
func TestAPIKeyPhoneChangeAnswersNoContent(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	rec, oldToken := env.verifiedBidder(phoneOldNumber)
	key := env.mintKey("_superusers", akSuperuserId, "phone:bidders")

	patch := func(query, number string) (int, string) {
		req := httptest.NewRequest(http.MethodPatch, "/api/collections/bidders/records/"+rec.Id+query, strings.NewReader(`{"phone":"`+number+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", key)
		rr := httptest.NewRecorder()
		env.mux.ServeHTTP(rr, req)

		return rr.Code, rr.Body.String()
	}

	// the same number: nothing changes, the sessions and the flag stay
	if s, b := patch("", phoneOldNumber); s != http.StatusNoContent || b != "" {
		t.Fatalf("unchanged number: %d %q", s, b)
	}
	same, _ := env.app.FindRecordById(env.col, rec.Id)
	if same.TokenKey() != rec.TokenKey() || !same.GetBool("phoneVerified") {
		t.Error("an unchanged number rotated the token key or cleared the flag")
	}
	if _, err := env.app.FindAuthRecordByToken(oldToken, core.TokenTypeAuth); err != nil {
		t.Errorf("an unchanged number ended a session: %v", err)
	}

	// a change: no body, even when the query asks for fields and expansions
	if s, b := patch("?expand=rel&fields=id,phone", phoneNewNumber); s != http.StatusNoContent || b != "" {
		t.Fatalf("change: %d %q", s, b)
	}
	if fresh, _ := env.app.FindRecordById(env.col, rec.Id); fresh.GetString("phone") != phoneNewNumber || fresh.GetBool("phoneVerified") {
		t.Error("the change was not made")
	}
}
