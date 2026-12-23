package apis_test

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #86, 86-6 stage 2): the author vault. The server only
// stores ciphertext, so these tests build envelopes and wrapped keys from
// random bytes: it cannot tell them from real ones, and that is the point.

func vb64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

func vaultWrapString() string { return vb64(16) + "." + vb64(12) + "." + vb64(48) }

func vaultEnvelope(keyID string) string {
	return "clv1." + keyID + "." + vb64(12) + "." + vb64(48) + "." + vb64(12) + "." + vb64(40)
}

// enableVault turns the author vault on for P1.
func (env *pastoralEnv) enableVault(on bool) {
	env.t.Helper()

	org, err := env.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	orgMust(env.t, err)

	org.Set("settings", map[string]any{core.PastoralVaultSetting: on})
	orgMust(env.t, env.app.Save(org))
}

func (env *pastoralEnv) enroll(who string) (int, map[string]any) {
	return env.do(http.MethodPut, "/api/pastoral-vault", map[string]any{
		"org": orgP1, "recoveryWrap": vaultWrapString(),
	}, env.fresh(who))
}

func (env *pastoralEnv) replace(who, expect string) (int, map[string]any) {
	return env.do(http.MethodPut, "/api/pastoral-vault", map[string]any{
		"org": orgP1, "recoveryWrap": vaultWrapString(), "expect": expect,
	}, env.fresh(who))
}

func (env *pastoralEnv) vaultNote(who, keyID, body string, extra map[string]any) (int, map[string]any) {
	payload := map[string]any{
		"org": orgP1, "author": orgUserID(who), "visibility": "private", "vault": true, "body": body,
	}
	for k, v := range extra {
		payload[k] = v
	}

	return env.do(http.MethodPost, "/api/collections/"+pastoralCol+"/records", payload, env.plain(who))
}

func TestPastoralVaultIsOffByDefault(t *testing.T) {
	env := newPastoralEnv(t)

	if s, _ := env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, env.plain("dave")); s != http.StatusNotFound {
		t.Fatalf("status with the vault off: %d", s)
	}

	if s, _ := env.enroll("dave"); s != http.StatusNotFound {
		t.Fatalf("enroll with the vault off: %d", s)
	}

	// a vault note cannot be made either
	if s, body := env.vaultNote("dave", "abcdefghijklmno", vaultEnvelope("abcdefghijklmno"), nil); s != http.StatusBadRequest {
		t.Fatalf("vault note with the vault off: %d %v", s, body)
	}

	// the opt-in must be a boolean
	org, _ := env.app.FindRecordById(core.CollectionNameOrgs, orgP1)
	org.Set("settings", map[string]any{core.PastoralVaultSetting: "yes"})

	if err := env.app.Save(org); err == nil {
		t.Fatal("pastoralVault must be a boolean")
	}

	// ordinary notes are unchanged
	if s, _ := env.view("dave", "private"); s != http.StatusOK {
		t.Fatalf("ordinary note: %d", s)
	}

	// signed-out and non-members get nothing, vault on or off
	env.enableVault(true)

	if s, _ := env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, ""); s != http.StatusUnauthorized {
		t.Fatalf("guest: %d", s)
	}

	if s, _ := env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, env.plain("erin")); s != http.StatusNotFound {
		t.Fatalf("non-member: %d", s)
	}
}

func TestPastoralVaultEnrollOnlyForSelf(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	s, body := env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, env.plain("dave"))
	if s != http.StatusOK || body["enabled"] != true || body["enrolled"] != false {
		t.Fatalf("status: %d %v", s, body)
	}

	// a fresh passkey is needed to set or replace the slots
	put := map[string]any{"org": orgP1, "recoveryWrap": vaultWrapString()}

	s, body = env.do(http.MethodPut, "/api/pastoral-vault", put, env.plain("dave"))
	if s != http.StatusForbidden || !strings.Contains(toJSON(body), "passkey_step_up_required") {
		t.Fatalf("without a fresh passkey: %d %v", s, body)
	}

	// API keys and superusers are refused, malformed material too
	if s, _ = env.do(http.MethodPut, "/api/pastoral-vault", put, auditSuperuserToken); s == http.StatusOK || s == http.StatusCreated {
		t.Fatalf("a superuser has no vault: %d", s)
	}

	for name, bad := range map[string]map[string]any{
		"no recovery slot":  {"org": orgP1},
		"short wrap":        {"org": orgP1, "recoveryWrap": "abc.def.ghi"},
		"plaintext wrap":    {"org": orgP1, "recoveryWrap": "my secret recovery key"},
		"prf without id":    {"org": orgP1, "recoveryWrap": vaultWrapString(), "prfWrap": vaultWrapString()},
		"id without prf":    {"org": orgP1, "recoveryWrap": vaultWrapString(), "prfCredentialId": vb64(32)},
		"id is not base64u": {"org": orgP1, "recoveryWrap": vaultWrapString(), "prfWrap": vaultWrapString(), "prfCredentialId": "not base64!"},
	} {
		if s, _ := env.do(http.MethodPut, "/api/pastoral-vault", bad, env.fresh("dave")); s != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, s)
		}
	}

	s, body = env.enroll("dave")
	if s != http.StatusCreated || body["enrolled"] != true || body["keyId"] == "" {
		t.Fatalf("enroll: %d %v", s, body)
	}

	if body["collection"] != pastoralCol || body["plaintextMax"] != float64(core.VaultPlaintextMax) {
		t.Fatalf("status carries the collection: %v", body)
	}

	// replacing keeps the same row (so every note envelope keeps naming it)
	keyID := body["keyId"]

	s, body = env.replace("dave", body["version"].(string))
	if s != http.StatusOK || body["keyId"] != keyID {
		t.Fatalf("replace: %d %v", s, body)
	}

	// the status is the caller's own: carol, who has not enrolled, sees nothing of dave's
	s, body = env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, env.plain("carol"))
	if s != http.StatusOK || body["enrolled"] != false || body["recoveryWrap"] != "" {
		t.Fatalf("carol: %d %v", s, body)
	}

	// the log names the steps and carries no key material
	for _, action := range []string{core.AuditActionVaultEnroll, core.AuditActionVaultReplace} {
		rows := env.audit(action)
		if len(rows) != 1 || strings.Contains(toJSON(rows[0].Get("after"))+toJSON(rows[0].Get("meta")), "Wrap") {
			t.Fatalf("%s audit entries: %d", action, len(rows))
		}
	}

	// the records API shows the rows to superusers only
	if s, _ := env.do(http.MethodGet, "/api/collections/"+core.CollectionNamePastoralVaultKeys+"/records", nil, env.plain("dave")); s == http.StatusOK {
		t.Fatal("a member must not list the key rows")
	}
}

func TestPastoralVaultNotesAreCiphertextOnly(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	// no vault yet: no vault notes
	if s, _ := env.vaultNote("dave", "abcdefghijklmno", vaultEnvelope("abcdefghijklmno"), nil); s != http.StatusBadRequest {
		t.Fatalf("a note before enrollment: %d", s)
	}

	_, st := env.enroll("dave")
	keyID, _ := st["keyId"].(string)

	// plaintext is refused, with a clear error naming the body
	for name, body := range map[string]string{
		"plain text":       "the family is struggling and asked for prayer",
		"wrong prefix":     strings.Replace(vaultEnvelope(keyID), "clv1", "clv2", 1),
		"a missing part":   "clv1." + keyID + "." + vb64(12) + "." + vb64(48) + "." + vb64(12),
		"short ciphertext": "clv1." + keyID + "." + vb64(12) + "." + vb64(48) + "." + vb64(12) + "." + vb64(10),
		"text as base64":   "clv1." + keyID + "." + vb64(12) + "." + vb64(48) + "." + vb64(12) + "." + base64.RawURLEncoding.EncodeToString([]byte("a plain note that was only base64 encoded")),
		"another key":      vaultEnvelope("zzzzzzzzzzzzzzz"),
	} {
		s, resp := env.vaultNote("dave", keyID, body, nil)
		if s != http.StatusBadRequest || !strings.Contains(toJSON(resp), "body") {
			t.Fatalf("%s: %d %v", name, s, resp)
		}
	}

	// only private and sealed notes can be vault notes
	if s, _ := env.vaultNote("dave", keyID, vaultEnvelope(keyID), map[string]any{"visibility": "clergy"}); s != http.StatusBadRequest {
		t.Fatalf("a clergy note in the vault: %d", s)
	}

	// somebody else's key is not yours
	if s, _ := env.vaultNote("carol", keyID, vaultEnvelope(keyID), nil); s != http.StatusBadRequest {
		t.Fatalf("carol with dave's key: %d", s)
	}

	s, note := env.vaultNote("dave", keyID, vaultEnvelope(keyID), nil)
	if s != http.StatusOK || note["vault"] != true || note["sealed"] != true {
		t.Fatalf("a good vault note (always sealed): %d %v", s, note)
	}

	// sealed with a wider visibility is allowed, and still author-only
	if s, n := env.vaultNote("dave", keyID, vaultEnvelope(keyID), map[string]any{"visibility": "clergy", "sealed": true}); s != http.StatusOK || n["sealed"] != true {
		t.Fatalf("a sealed vault note: %d %v", s, n)
	}

	id, _ := note["id"].(string)
	url := "/api/collections/" + pastoralCol + "/records/" + id

	// a plaintext edit, a move out of the vault, a wider visibility: all refused
	for name, patch := range map[string]map[string]any{
		"plaintext edit": {"body": "now it is plain"},
		"leave":          {"vault": false, "body": "plain"},
		"widen":          {"visibility": "congregation", "body": vaultEnvelope(keyID)},
		"unseal":         {"sealed": false},
	} {
		s, resp := env.do(http.MethodPatch, url, patch, env.plain("dave"))
		if name == "unseal" {
			if s != http.StatusOK || resp["sealed"] != true {
				t.Fatalf("a vault note stays sealed: %d %v", s, resp)
			}

			continue
		}

		if s != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, s, resp)
		}
	}

	// an ordinary note cannot be moved into the vault
	if s, _ := env.do(http.MethodPatch, "/api/collections/"+pastoralCol+"/records/"+env.notes["private"],
		map[string]any{"vault": true, "body": vaultEnvelope(keyID)}, env.plain("dave")); s != http.StatusBadRequest {
		t.Fatalf("into the vault: %d", s)
	}

	// a new envelope is an ordinary edit
	if s, _ := env.do(http.MethodPatch, url, map[string]any{"body": vaultEnvelope(keyID)}, env.plain("dave")); s != http.StatusOK {
		t.Fatalf("re-encrypted edit: %d", s)
	}

	// the body cannot be searched, filtered or sorted by anybody
	for _, q := range []string{`filter=body~"struggling"`, `sort=body`, `filter=body="x"`} {
		if s, _ := env.do(http.MethodGet, "/api/collections/"+pastoralCol+"/records?"+q, nil, env.plain("dave")); s == http.StatusOK {
			t.Fatalf("%s must be refused", q)
		}
	}

	// a moderator can archive it and does not get the ciphertext
	s, resp := env.do(http.MethodPatch, url, map[string]any{"archived": true}, env.plain("frank"))
	if s != http.StatusOK {
		t.Fatalf("moderator archive: %d %v", s, resp)
	}

	if _, has := resp["body"]; has {
		t.Fatalf("a moderator must not get the ciphertext: %v", resp)
	}
}

func TestPastoralVaultBreakGlassIsRefused(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	_, st := env.enroll("dave")
	keyID, _ := st["keyId"].(string)

	_, note := env.vaultNote("dave", keyID, vaultEnvelope(keyID), nil)
	env.notes["vault"], _ = note["id"].(string)

	s, body := env.request("carol", "vault", goodReason, 2)
	if s != http.StatusConflict || !strings.Contains(toJSON(body), "vault notes") {
		t.Fatalf("break-glass on a vault note: %d %v", s, body)
	}

	if rows, _ := env.app.FindRecordsByFilter(core.CollectionNameBreakGlass, "recordId={:r}", "", 0, 0, map[string]any{"r": env.notes["vault"]}); len(rows) != 0 {
		t.Fatalf("no grant may exist: %d", len(rows))
	}

	// an ordinary sealed note still works
	if s, body := env.request("carol", "sealed", goodReason, 2); s != http.StatusCreated {
		t.Fatalf("ordinary break-glass is unchanged: %d %v", s, body)
	}
}

func TestPastoralVaultAuditRecordsTheFetch(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	_, st := env.enroll("dave")
	keyID, _ := st["keyId"].(string)

	_, note := env.vaultNote("dave", keyID, vaultEnvelope(keyID), nil)
	id, _ := note["id"].(string)
	url := "/api/collections/" + pastoralCol + "/records/" + id

	// the author's own read is not logged (as for any note of the author)
	if s, _ := env.do(http.MethodGet, url, nil, env.plain("dave")); s != http.StatusOK {
		t.Fatalf("author read: %d", s)
	}

	if n := len(env.audit(core.AuditActionRead)); n != 0 {
		t.Fatalf("the author's read is not logged: %d", n)
	}

	// a superuser can fetch the ciphertext, and the log says "fetched", nothing more
	s, body := env.do(http.MethodGet, url, nil, auditSuperuserToken)
	if s != http.StatusOK || !strings.HasPrefix(body["body"].(string), "clv1.") {
		t.Fatalf("superuser fetch: %d %v", s, body)
	}

	rows := env.audit(core.AuditActionRead)
	if len(rows) != 1 {
		t.Fatalf("read entries: %d", len(rows))
	}

	meta := toJSON(rows[0].Get("meta"))
	for _, want := range []string{`"vault":true`, `"fetched":true`, `"superuser":true`, id} {
		if !strings.Contains(meta, want) {
			t.Fatalf("the entry lacks %s: %s", want, meta)
		}
	}
}

func TestPastoralVaultSurvivesStaffRecovery(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	// the ceremony user is a member of P1 with a real passkey
	members, _ := env.app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	m := core.NewRecord(members)
	m.Set("org", orgP1)
	m.Set("user", ceremonyUserID)
	m.Set("role", "member")
	m.Set("status", "active")
	orgMust(t, env.app.Save(m))

	oldAuth := newSoftAuthenticator(t, "example.com")
	rowID := registerPasskey(t, env.ceremonyEnv, oldAuth, "old laptop")

	cred, err := env.app.FindRecordById(core.CollectionNameWebAuthnCredentials, rowID)
	orgMust(t, err)

	user, err := env.app.FindRecordById("users", ceremonyUserID)
	orgMust(t, err)

	tok, err := user.NewPasskeyAuthToken(time.Now(), true)
	orgMust(t, err)

	prfWrap := vaultWrapString()
	put := map[string]any{"org": orgP1, "recoveryWrap": vaultWrapString(), "prfWrap": prfWrap, "prfCredentialId": cred.GetString("credentialId")}

	if s, body := env.do(http.MethodPut, "/api/pastoral-vault", put, tok); s != http.StatusCreated || body["prfCredentialPresent"] != true {
		t.Fatalf("enroll with a PRF slot: %d %v", s, body)
	}

	// staff-vouched recovery: the passkey reset removes the old passkeys
	resetTok, err := user.NewStaffPasskeyResetToken()
	orgMust(t, err)

	if s, body := resetFinish(t, env.ceremonyEnv, resetTok, newSoftAuthenticator(t, "example.com"), "new phone"); s != http.StatusCreated {
		t.Fatalf("reset: %d %v", s, body)
	}

	user, _ = env.app.FindRecordById("users", ceremonyUserID)

	after, err := user.NewAuthToken()
	orgMust(t, err)

	s, body := env.do(http.MethodGet, "/api/pastoral-vault?org="+orgP1, nil, after)
	if s != http.StatusOK || body["enrolled"] != true {
		t.Fatalf("the vault must survive recovery: %d %v", s, body)
	}

	if body["prfWrap"] != prfWrap || body["recoveryWrap"] == "" {
		t.Fatalf("the key material is kept: %v", body)
	}

	// the PRF slot belonged to a passkey that is gone: the page asks for a new one
	if body["prfCredentialPresent"] != false {
		t.Fatalf("the dead PRF slot must be reported: %v", body)
	}
}

func TestPastoralVaultHoldReviewSaysCiphertext(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	_, st := env.enroll("dave")
	keyID, _ := st["keyId"].(string)

	_, note := env.vaultNote("dave", keyID, vaultEnvelope(keyID), map[string]any{"subject": orgUserID("carol")})
	id, _ := note["id"].(string)

	hold := core.NewRecord(mustCollection(t, env.app, core.CollectionNamePastoralHolds))
	hold.Set("collection", pastoralCol)
	hold.Set("recordId", id)
	hold.Set("org", orgP1)
	hold.Set("subject", orgUserID("carol"))
	hold.Set("state", core.PastoralHoldHeld)
	orgMust(t, env.app.Save(hold))

	s, body := env.do(http.MethodGet, "/api/gdpr/pastoral-holds/"+hold.Id, nil, env.plain("alice"))
	if s != http.StatusOK || body["vault"] != true || !strings.Contains(toJSON(body["vaultInstructions"]), "ciphertext") {
		t.Fatalf("review: %d %v", s, body)
	}
}

func TestPastoralVaultSchemaUpgrade(t *testing.T) {
	env := newPastoralEnv(t)

	col := mustCollection(t, env.app, pastoralCol)
	if col.Fields.GetByName("vault") == nil {
		t.Fatal("the template has the vault field")
	}

	// a collection made before the vault gets the field, once
	col.Fields.RemoveByName("vault")
	orgMust(t, env.app.Save(col))

	changed, err := core.UpgradePastoralVault(env.app)
	if err != nil || len(changed) != 1 || changed[0] != pastoralCol {
		t.Fatalf("upgrade: %v %v", changed, err)
	}

	if changed, _ = core.UpgradePastoralVault(env.app); len(changed) != 0 {
		t.Fatalf("the upgrade is idempotent: %v", changed)
	}

	// the locked rules did not change
	col = mustCollection(t, env.app, pastoralCol)
	if problems := core.PastoralRuleProblems(pastoralCol, core.OrgRuleSet{
		List: col.ListRule, View: col.ViewRule, Create: col.CreateRule, Update: col.UpdateRule, Delete: col.DeleteRule,
	}); len(problems) != 0 {
		t.Fatalf("rules: %v", problems)
	}

	// the key table is superuser-only, and in the data map
	keys := mustCollection(t, env.app, core.CollectionNamePastoralVaultKeys)
	if keys.ListRule != nil || keys.ViewRule != nil || keys.CreateRule != nil || keys.UpdateRule != nil || keys.DeleteRule != nil {
		t.Fatal("the key rows are served by /api/pastoral-vault only")
	}
}

func TestPastoralVaultWriteIsCompareAndSwap(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	s, first := env.enroll("dave")
	if s != http.StatusCreated {
		t.Fatalf("enroll: %d %v", s, first)
	}

	// the status lists the caller's own passkey ids (none here), for the PRF prompt
	if ids, ok := first["credentialIds"].([]any); !ok || len(ids) != 0 {
		t.Fatalf("credentialIds: %v", first["credentialIds"])
	}

	row := core.FindVaultKey(env.app, orgP1, orgUserID("dave"))
	before := row.GetString("recoveryWrap")

	// a stale second enroll (two tabs on the enroll screen) is refused and changes nothing
	if s, body := env.enroll("dave"); s != http.StatusConflict {
		t.Fatalf("double enroll: %d %v", s, body)
	}

	if after := core.FindVaultKey(env.app, orgP1, orgUserID("dave")); after.Id != row.Id || after.GetString("recoveryWrap") != before {
		t.Fatal("a refused enroll must leave the row unchanged")
	}

	// a replace made against an old version is refused
	if s, body := env.replace("dave", "0123"); s != http.StatusConflict {
		t.Fatalf("stale replace: %d %v", s, body)
	}

	if core.FindVaultKey(env.app, orgP1, orgUserID("dave")).GetString("recoveryWrap") != before {
		t.Fatal("a refused replace must leave the row unchanged")
	}

	// a fresh replace works, and moves the version on: the old one is now stale
	s, second := env.replace("dave", first["version"].(string))
	if s != http.StatusOK || second["version"] == first["version"] || second["keyId"] != first["keyId"] {
		t.Fatalf("fresh replace: %d %v", s, second)
	}

	if s, _ := env.replace("dave", first["version"].(string)); s != http.StatusConflict {
		t.Fatalf("replace with the version before the last one: %d", s)
	}

	// a replace for someone who never enrolled is refused too
	if s, _ := env.do(http.MethodPut, "/api/pastoral-vault", map[string]any{
		"org": orgP1, "recoveryWrap": vaultWrapString(), "expect": "abc",
	}, env.fresh("carol")); s != http.StatusConflict {
		t.Fatalf("replace without a row: %d", s)
	}
}

func TestPastoralVaultNoteSurvivesLostKeyRow(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	_, st := env.enroll("dave")
	keyID, _ := st["keyId"].(string)

	_, note := env.vaultNote("dave", keyID, vaultEnvelope(keyID), map[string]any{"subject": orgUserID("carol")})
	id, _ := note["id"].(string)
	url := "/api/collections/" + pastoralCol + "/records/" + id

	// the author is erased: the key row goes, the note stays as ciphertext
	row := core.FindVaultKey(env.app, orgP1, orgUserID("dave"))
	orgMust(t, env.app.Delete(row))

	// erasing the subject must still unlink the note
	if _, _, err := core.UnlinkPastoralSubject(env.app, nil, orgUserID("carol")); err != nil {
		t.Fatalf("unlink after the key row is gone: %v", err)
	}

	rec, err := env.app.FindRecordById(pastoralCol, id)
	orgMust(t, err)

	if rec.GetString("subject") != "" {
		t.Fatal("the subject must be unlinked")
	}

	// a moderator archive works too
	if s, resp := env.do(http.MethodPatch, url, map[string]any{"archived": true}, env.plain("frank")); s != http.StatusOK {
		t.Fatalf("archive after the key row is gone: %d %v", s, resp)
	}

	// but a new body still needs a key row
	if s, resp := env.do(http.MethodPatch, url, map[string]any{"body": vaultEnvelope(keyID)}, env.plain("dave")); s != http.StatusBadRequest {
		t.Fatalf("a new body without a key row: %d %v", s, resp)
	}
}

func TestPastoralVaultDirectWritesAreAudited(t *testing.T) {
	env := newPastoralEnv(t)
	env.enableVault(true)

	if s, _ := env.enroll("dave"); s != http.StatusCreated {
		t.Fatalf("enroll: %d", s)
	}

	// the route's own writes are not logged twice
	for _, a := range []string{core.AuditActionVaultDirectCreate, core.AuditActionVaultDirectUpdate} {
		if n := len(env.audit(a)); n != 0 {
			t.Fatalf("%s through SaveVaultKey: %d", a, n)
		}
	}

	row := core.FindVaultKey(env.app, orgP1, orgUserID("dave"))

	// a direct overwrite
	row.Set("recoveryWrap", vaultWrapString())
	orgMust(t, env.app.Save(row))

	rows := env.audit(core.AuditActionVaultDirectUpdate)
	if len(rows) != 1 || !strings.Contains(toJSON(rows[0].Get("meta")), "recoveryWrap") {
		t.Fatalf("direct update entries: %d", len(rows))
	}

	// a direct delete (what an erasure or an org cascade does too)
	orgMust(t, env.app.Delete(row))

	rows = env.audit(core.AuditActionVaultDirectDelete)
	if len(rows) != 1 || rows[0].GetString("targetId") != row.Id {
		t.Fatalf("direct delete entries: %d", len(rows))
	}

	// no key material, and no user id, in the entries
	meta := toJSON(rows[0].Get("meta")) + toJSON(rows[0].Get("before")) + toJSON(rows[0].Get("after"))
	if strings.Contains(meta, row.GetString("recoveryWrap")) || strings.Contains(meta, orgUserID("dave")) {
		t.Fatalf("the entry leaks: %s", meta)
	}
}
