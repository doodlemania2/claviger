package apis_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local (Claviger #92): whoever held a mailbox while the domain had lapsed
// must not walk into the organization role that the person gets back.

type returnEnv struct {
	*recheckEnv
	connID string
	seen   time.Time // when the TXT record was last found
}

// newReturnEnv lets the domain lapse. ann has one sign-in method of each kind
// from before (old-...), and one from between the last check that found the
// record and the first that missed it (new-...). Then the domain is verified
// again.
func newReturnEnv(t *testing.T) *returnEnv {
	t.Helper()

	e := &returnEnv{}

	e.recheckEnv = newLapsedEnv(t, func(r *recheckEnv) {
		e.recheckEnv = r
		e.connID = r.claim().GetString("connection")
		r.days(1)
		e.seen = r.now
	})

	for prefix, at := range map[string]time.Time{"old-": e.seen.Add(-time.Hour), "new-": e.seen.Add(time.Hour)} {
		seedPasskey(t, e.app, e.ann(), prefix+"key")
		e.setTimes(core.CollectionNameWebAuthnCredentials, dbx.HashExp{"credentialId": prefix + "key"}, at)

		link := core.NewExternalAuth(e.app)
		link.SetCollectionRef(e.ann().Collection().Id)
		link.SetRecordRef(e.ann().Id)
		link.SetProvider(map[string]string{"old-": "google", "new-": "github"}[prefix])
		link.SetProviderId(prefix + "link")
		orgMust(t, e.app.Save(link))
		e.setTimes(core.CollectionNameExternalAuths, dbx.HashExp{"providerId": prefix + "link"}, at)
	}

	// the link of the sign-in itself may be new, too
	e.setTimes(core.CollectionNameExternalAuths, dbx.HashExp{"provider": "sso:" + e.connID}, e.seen.Add(time.Hour))

	e.publishTXT(e.domainID, ssoDomain)

	if got := e.must(e.admin(http.MethodPost, "/api/orgs/"+orgP1+"/sso/domains/"+e.domainID+"/verify", ""), 200); got["verified"] != true {
		t.Fatalf("expected verified: %v", got)
	}

	e.app.TestMailer.Reset()

	return e
}

func (e *returnEnv) ann() *core.Record {
	e.t.Helper()

	u, err := e.app.FindRecordById("users", e.memberOf(orgP1, annMail).GetString("user"))
	orgMust(e.t, err)

	return u
}

func (e *returnEnv) setTimes(table string, where dbx.HashExp, at time.Time) {
	e.t.Helper()

	d, err := types.ParseDateTime(at)
	orgMust(e.t, err)

	res, err := e.app.NonconcurrentDB().Update(table, dbx.Params{"created": d.String(), "updated": d.String()}, where).Execute()
	orgMust(e.t, err)

	if n, _ := res.RowsAffected(); n != 1 {
		e.t.Fatalf("%s: %d rows", table, n)
	}
}

func (e *returnEnv) seedTOTP(at time.Time) {
	e.t.Helper()

	m := core.NewTOTP(e.app)
	m.SetCollectionRef(e.ann().Collection().Id)
	m.SetRecordRef(e.ann().Id)
	orgMust(e.t, m.SetSecret(e.app, "JBSWY3DPEHPK3PXP"))
	m.SetEnabled(true)
	orgMust(e.t, e.app.Save(m))
	e.setTimes(core.CollectionNameTOTPs, dbx.HashExp{"recordRef": e.ann().Id}, at)
}

func (e *returnEnv) returns() (ok bool) {
	e.t.Helper()

	return e.signIn(e.browser(), e.connID, idClaims("ann", annMail, true, nil)).Query().Get("sso_code") != ""
}

func (e *returnEnv) has(table, field, value string) bool {
	e.t.Helper()

	n, err := e.app.CountRecords(table, dbx.HashExp{field: value})
	orgMust(e.t, err)

	return n > 0
}

func TestSSOLapseReturnRemovesWhatWasAddedMeanwhile(t *testing.T) {
	e := newReturnEnv(t)
	e.seedTOTP(e.seen.Add(time.Hour))

	u := e.ann()
	u.SetPassword("attackers-password")
	orgMust(t, e.app.Save(u))

	if !e.returns() || e.memberOf(orgP1, annMail).GetString("status") != "active" {
		t.Fatal("ann should be back")
	}

	if e.has(core.CollectionNameWebAuthnCredentials, "credentialId", "new-key") {
		t.Error("the attacker's passkey still works")
	}

	if e.has(core.CollectionNameExternalAuths, "providerId", "new-link") {
		t.Error("the attacker's linked account still works")
	}

	if e.has(core.CollectionNameTOTPs, "recordRef", e.ann().Id) {
		t.Error("the attacker's authenticator still works")
	}

	if e.ann().ValidatePassword("attackers-password") {
		t.Error("the attacker's password still works")
	}

	if !e.has(core.CollectionNameExternalAuths, "provider", "sso:"+e.connID) {
		t.Error("the link of this sign-in must stay")
	}

	rows, err := e.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_lapse_return'", "", 0, 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("one audit entry: %d %v", len(rows), err)
	}

	for _, want := range []string{`"passkeys":1`, `"links":1`, `"totp":1`, `"passwordReset":true`, e.seen.UTC().Format("2006-01-02 15:04")} {
		if meta := tests.CompactJSON(rows[0].GetString("meta")); !strings.Contains(meta, want) {
			t.Errorf("the audit entry misses %s: %s", want, meta)
		}
	}

	for range 100 { // sent beside the sign-in
		if e.app.TestMailer.TotalSend() > 0 {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	msgs := e.app.TestMailer.Messages()
	if len(msgs) != 1 || msgs[0].To[0].Address != annMail {
		t.Fatalf("ann is told once: %v", msgs)
	}

	for _, want := range []string{"passkeys", "linked sign-in accounts", "authenticator", "add it again", ssoDomain, e.seen.UTC().Format(time.DateOnly)} {
		if !strings.Contains(msgs[0].HTML, want) {
			t.Errorf("the mail misses %q", want)
		}
	}

	if emptyPlaceholder.MatchString(msgs[0].Subject + msgs[0].HTML) {
		t.Error("a placeholder is left in the mail")
	}

	// a passkey added after the return is the person's own
	seedPasskey(t, e.app, e.ann(), "later-key")

	if !e.returns() || !e.has(core.CollectionNameWebAuthnCredentials, "credentialId", "later-key") {
		t.Error("only the return cleans up")
	}
}

func TestSSOLapseReturnKeepsOlderSignInMethods(t *testing.T) {
	e := newReturnEnv(t)
	e.seedTOTP(e.seen.Add(-time.Hour))

	if !e.returns() || e.memberOf(orgP1, annMail).GetString("status") != "active" {
		t.Fatal("ann should be back")
	}

	if !e.has(core.CollectionNameWebAuthnCredentials, "credentialId", "old-key") ||
		!e.has(core.CollectionNameExternalAuths, "providerId", "old-link") ||
		!e.has(core.CollectionNameTOTPs, "recordRef", e.ann().Id) {
		t.Fatal("what is older than the lapse stays")
	}
}

func TestSSOLapseReturnFailsClosed(t *testing.T) {
	e := newReturnEnv(t)
	release := tests.BlockWrites(t, e.app, "lapse_return", core.CollectionNameWebAuthnCredentials, "DELETE", "")

	if e.returns() || e.memberOf(orgP1, annMail).GetString("status") != "suspended" {
		t.Fatal("no clean-up, no role")
	}

	if !e.has(core.CollectionNameExternalAuths, "providerId", "new-link") || e.audited("sso_lapse_return") != 0 {
		t.Fatal("nothing of a failed return is stored")
	}

	release()

	if !e.returns() || e.memberOf(orgP1, annMail).GetString("status") != "active" {
		t.Fatal("the next sign-in completes it")
	}
}

func TestSSOLapseReturnNotToAChangedAddress(t *testing.T) {
	e := newReturnEnv(t)

	u := e.ann()
	id := e.memberOf(orgP1, annMail).Id

	u.SetEmail("attacker@evil.test")
	orgMust(t, e.app.UnsafeWithoutHooks().SaveNoValidate(u))
	e.returns()

	m, err := e.app.FindRecordById(core.CollectionNameOrgMembers, id)
	orgMust(t, err)

	if m.GetString("status") != "suspended" {
		t.Fatal("whoever had the mailbox can reset the password at the new address: an administrator decides")
	}
}

func TestSSOLapseReturnWithoutAKnownStartRemovesAll(t *testing.T) {
	e := newReturnEnv(t)
	e.setMember(e.memberOf(orgP1, annMail), map[string]any{"ssoLapsedSince": ""})

	if !e.returns() || e.has(core.CollectionNameWebAuthnCredentials, "credentialId", "old-key") {
		t.Fatal("nothing tells what is older")
	}
}
