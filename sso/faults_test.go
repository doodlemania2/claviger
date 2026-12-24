package sso_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

// Storage failures and odd states of inbound single sign-on: each one is
// reported, and leaves nothing half done.

// row stores a record with the given fields, without validation or hooks.
func (env *covEnv) row(t *testing.T, collection string, data map[string]any) *core.Record {
	t.Helper()

	col, err := env.app.FindCollectionByNameOrId(collection)
	if err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(col)
	r.Id = core.GenerateDefaultRandomId()
	r.Load(data)

	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(r); err != nil {
		t.Fatal(err)
	}

	return r
}

func (env *covEnv) member(t *testing.T, email, role, source string, extra map[string]any) (*core.Record, *core.Record) {
	t.Helper()

	u := env.seedUser(t, email, true)
	data := map[string]any{"org": covOrg, "user": u.Id, "role": role, "status": "active", "source": source}

	for k, v := range extra {
		data[k] = v
	}

	return u, env.row(t, core.CollectionNameOrgMembers, data)
}

func (env *covEnv) reload(t *testing.T, r *core.Record) *core.Record {
	t.Helper()

	fresh, err := env.app.FindRecordById(r.Collection().Name, r.Id)
	if err != nil {
		t.Fatal(err)
	}

	return fresh
}

func (env *covEnv) audits(t *testing.T, action string) int {
	t.Helper()

	rows, err := env.app.FindAllRecords(core.CollectionNameAuditLog, dbx.HashExp{"action": action})
	if err != nil {
		t.Fatal(err)
	}

	return len(rows)
}

// hide makes every query on a table fail.
func (env *covEnv) hide(t *testing.T, table string) {
	t.Helper()

	if _, err := env.app.NonconcurrentDB().NewQuery("ALTER TABLE {{" + table + "}} RENAME TO {{hidden_" + table + "}}").Execute(); err != nil {
		t.Fatal(err)
	}
}

func (env *covEnv) exec(t *testing.T, query string, params dbx.Params) {
	t.Helper()

	if _, err := env.app.NonconcurrentDB().NewQuery(query).Bind(params).Execute(); err != nil {
		t.Fatal(err)
	}
}

func ago(d time.Duration) string {
	v, _ := types.ParseDateTime(time.Now().Add(-d))
	return v.String()
}

// ---- the connection page -------------------------------------------------------

func (env *covEnv) connectionRecord(t *testing.T, data map[string]any) *core.Record {
	t.Helper()

	base := map[string]any{"org": covOrg, "type": "oidc", "name": "Cov", "issuer": "https://idp.example.org", "clientId": "c"}
	for k, v := range data {
		base[k] = v
	}

	col, err := env.app.FindCollectionByNameOrId(core.CollectionNameSSOConnections)
	if err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(col)
	r.Id = covConn
	r.Load(base)

	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(r); err != nil {
		t.Fatal(err)
	}

	return r
}

func notice(list []sso.Notice, code string) string {
	for _, n := range list {
		if n.Code == code {
			return n.Message
		}
	}

	return ""
}

func TestConnectionNoticesNameThePeopleWithheldGroups(t *testing.T) {
	env := newCovEnv(t)
	rec := env.connectionRecord(t, map[string]any{"roleMapping": `{"g":"admin"}`})

	for i := range 6 {
		env.member(t, string(rune('a'+i))+"@"+covDomain, "admin", "sso",
			map[string]any{"ssoGroupsWithheld": covConn, "ssoGroupsAt": ago(time.Duration(10-i) * time.Hour)})
	}

	env.member(t, "lost@"+covDomain, "member", "sso",
		map[string]any{"ssoGroupsWithheld": covConn, "ssoDroppedRole": "admin", "ssoGroupsAt": ago(100 * time.Hour)})
	// an account that is gone is named by its id
	env.row(t, core.CollectionNameOrgMembers, map[string]any{"org": covOrg, "user": "goneaccount0001", "role": "member",
		"status": "active", "source": "sso", "ssoGroupsWithheld": covConn, "ssoDroppedRole": "admin", "ssoGroupsAt": ago(time.Hour)})

	list := sso.ConnectionNotices(env.app, rec)

	keep := notice(list, "groups_overage")
	if !strings.Contains(keep, "a@"+covDomain) || !strings.Contains(keep, "and 1 more") || strings.Contains(keep, "f@"+covDomain) {
		t.Errorf("who keeps the role: %q", keep)
	}

	lost := notice(list, "groups_overage_demoted")
	if !strings.Contains(lost, "lost@"+covDomain+" (was admin)") || !strings.Contains(lost, "goneaccount0001 (was admin)") {
		t.Errorf("who lost it: %q", lost)
	}

	env.hide(t, core.CollectionNameOrgMembers)

	if got := sso.ConnectionNotices(env.app, rec); notice(got, "groups_overage") != "" {
		t.Errorf("notices without the members table: %v", got)
	}
}

func TestConnectionNoticesOfAConnectionThatCannotBeRead(t *testing.T) {
	env := newCovEnv(t)
	rec := env.connectionRecord(t, map[string]any{"samlKeys": "not-sealed"})
	rec.Set("roleMapping", `["not a mapping"]`)

	got := sso.ConnectionNotices(env.app, rec)
	if len(got) != 1 || got[0].Code != "saml_keys_unsealed" {
		t.Fatalf("got %v", got)
	}
}

func TestConnectionNoticesAboutLapsedDomains(t *testing.T) {
	env := newCovEnv(t)
	rec := env.connectionRecord(t, nil)

	env.exec(t, "UPDATE {{_ssoDomains}} SET [[status]]='pending', [[lapsedAt]]={:at}", dbx.Params{"at": ago(time.Hour)})

	if got := notice(sso.ConnectionNotices(env.app, rec), "last_owner_lapsed_domain"); got != "" {
		t.Fatalf("no owner at all: %q", got)
	}

	env.member(t, "boss@"+covDomain, "owner", "manual", nil)
	env.row(t, core.CollectionNameOrgMembers, map[string]any{"org": covOrg, "user": "goneaccount0001", "role": "owner", "status": "active"})
	env.member(t, "out@"+covDomain, "member", "sso", map[string]any{"status": "suspended", "ssoLapsedDomain": covDomain})
	env.row(t, core.CollectionNameOrgMembers, map[string]any{"org": covOrg, "user": "goneaccount0002", "role": "member",
		"status": "suspended", "source": "sso", "ssoLapsedDomain": covDomain})

	list := sso.ConnectionNotices(env.app, rec)

	if got := notice(list, "last_owner_lapsed_domain"); !strings.Contains(got, "boss@"+covDomain) || strings.Contains(got, "goneaccount") {
		t.Errorf("owners: %q", got)
	}

	if got := notice(list, "lapsed_members"); !strings.Contains(got, "out@"+covDomain) || strings.Contains(got, "goneaccount") {
		t.Errorf("suspended members: %q", got)
	}

	env.hide(t, core.CollectionNameOrgMembers)

	if got := sso.ConnectionNotices(env.app, rec); len(got) != 0 {
		t.Errorf("notices without the members table: %v", got)
	}
}

// ---- withheld groups -----------------------------------------------------------

func TestDropWithheldRolesDemotesWhenTheConnectionIsGone(t *testing.T) {
	env := newCovEnv(t)
	_, m := env.member(t, "a@"+covDomain, "admin", "sso",
		map[string]any{"ssoGroupsWithheld": "deletedconn0001", "ssoGroupsAt": ago(96 * time.Hour)})

	if err := sso.DropWithheldRoles(env.app, context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}

	if got := env.reload(t, m); got.GetString("role") != "member" || got.GetString("ssoDroppedRole") != "admin" {
		t.Fatalf("role %q, dropped %q", got.GetString("role"), got.GetString("ssoDroppedRole"))
	}
}

func TestDropWithheldRolesIsAllOrNothing(t *testing.T) {
	for name, breakIt := range map[string]func(t *testing.T, env *covEnv){
		"the role cannot be changed": func(t *testing.T, env *covEnv) {
			tests.BlockWrites(t, env.app, "no_role", core.CollectionNameOrgMembers, "UPDATE", "role")
		},
		"the dropped role cannot be noted": func(t *testing.T, env *covEnv) {
			tests.BlockWrites(t, env.app, "no_note", core.CollectionNameOrgMembers, "UPDATE", "ssoDroppedRole")
		},
		"the audit entry cannot be written": func(t *testing.T, env *covEnv) {
			tests.BlockWrites(t, env.app, "no_audit", core.CollectionNameAuditLog, "INSERT", "")
		},
		"the organization cannot be read": func(t *testing.T, env *covEnv) {
			env.exec(t, "DELETE FROM {{_orgs}}", nil)
		},
		"the members cannot be listed": func(t *testing.T, env *covEnv) { env.hide(t, core.CollectionNameOrgMembers) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newCovEnv(t)
			_, m := env.member(t, "a@"+covDomain, "admin", "sso",
				map[string]any{"ssoGroupsWithheld": covConn, "ssoGroupsAt": ago(96 * time.Hour)})
			breakIt(t, env)

			if err := sso.DropWithheldRoles(env.app, context.Background(), time.Now()); err == nil {
				t.Fatal("the failure was not reported")
			}

			if name == "the members cannot be listed" {
				return
			}

			if got := env.reload(t, m); got.GetString("role") != "admin" || got.GetString("ssoDroppedRole") != "" {
				t.Errorf("half done: role %q, dropped %q", got.GetString("role"), got.GetString("ssoDroppedRole"))
			}
		})
	}
}

func TestSignInThatCannotRecordTheGroupsIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		table, event, column string
		groups               string
	}{
		"listed groups cannot be noted":   {core.CollectionNameOrgMembers, "UPDATE", "ssoGroupsAt", ""},
		"withheld groups cannot be noted": {core.CollectionNameOrgMembers, "UPDATE", "ssoGroupsWithheld", sso.GroupsOverage},
		"the audit cannot be written":     {core.CollectionNameAuditLog, "INSERT", "", sso.GroupsOverage},
	} {
		t.Run(name, func(t *testing.T) {
			env := newCovEnv(t)
			env.conn.RoleMapping = map[string]string{"g": "admin"}
			u, m := env.member(t, "a@"+covDomain, "member", "sso", nil)
			tests.BlockWrites(t, env.app, "no_groups", tc.table, tc.event, tc.column)

			_, err := sso.ProvisionLogin(env.app, context.Background(), "192.0.2.1", env.conn,
				&sso.Identity{Subject: "s", Email: u.Email(), EmailVerified: true, GroupsState: tc.groups})
			if err == nil {
				t.Fatal("signed in")
			}

			if got := env.reload(t, m); got.GetString("ssoGroupsWithheld") != "" || !got.GetDateTime("ssoGroupsAt").IsZero() {
				t.Errorf("a partial note: %v", got.FieldsData())
			}

			if links, _ := env.app.FindAllExternalAuthsByRecord(u); len(links) != 0 {
				t.Errorf("the refused sign-in linked the account: %v", links)
			}
		})
	}
}

// ---- provisioning ----------------------------------------------------------------

func TestProvisionFailuresLeaveNoAccountBehind(t *testing.T) {
	for name, table := range map[string]string{
		"the account cannot be created":    "users",
		"the membership cannot be created": core.CollectionNameOrgMembers,
	} {
		t.Run(name, func(t *testing.T) {
			env := newCovEnv(t)
			env.conn.JIT = true
			tests.BlockWrites(t, env.app, "no_insert", table, "INSERT", "")

			out, err := env.login("new@" + covDomain)
			if e, ok := sso.AsError(err); out != nil || !ok || !e.IsFault() {
				t.Fatalf("want a fault, got %v %v", out, err)
			}

			if _, err := env.app.FindAuthRecordByEmail("users", "new@"+covDomain); err == nil {
				t.Fatal("the account stayed")
			}
		})
	}
}

func TestProvisionThatCannotSyncTheRoleKeepsTheOldOne(t *testing.T) {
	env := newCovEnv(t)
	u, m := env.member(t, "a@"+covDomain, "viewer", "sso", nil)
	tests.BlockWrites(t, env.app, "no_role", core.CollectionNameOrgMembers, "UPDATE", "role")

	_, err := env.login(u.Email())
	if e, ok := sso.AsError(err); !ok || e.Code != "membership_failed" || !e.IsFault() {
		t.Fatalf("got %v", err)
	}

	if role := env.reload(t, m).GetString("role"); role != "viewer" {
		t.Errorf("role %q", role)
	}
}

// An account that signs in with a proved number, and whose address cannot be
// removed, is not handed to the provider's person.
func TestProvisionRefusesAnAddressThatAProvedPhoneOwns(t *testing.T) {
	env, u := newLapsedPhoneEnv(t, false, "")
	users := u.Collection()
	users.Fields.GetByName("email").(*core.EmailField).Required = true

	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(users); err != nil {
		t.Fatal(err)
	}

	if err := env.app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	env.exec(t, "UPDATE {{users}} SET [[verified]]=FALSE WHERE [[id]]={:id}", dbx.Params{"id": u.Id})

	_, err := env.login("ann@" + covDomain)
	if e, ok := sso.AsError(err); !ok || e.Code != "email_claimed" {
		t.Fatalf("got %v", err)
	}

	fresh, _ := env.app.FindRecordById("users", u.Id)
	if fresh.Email() != "ann@"+covDomain || fresh.Verified() {
		t.Errorf("the account changed: %q %v", fresh.Email(), fresh.Verified())
	}
}

func TestProvisionRefusesToLinkWhenTheLinksCannotBeRead(t *testing.T) {
	env := newCovEnv(t)
	u := env.seedUser(t, "owner@"+covDomain, true)
	env.hide(t, core.CollectionNameExternalAuths)

	if _, err := env.login(u.Email()); err == nil {
		t.Fatal("linked without knowing what the account is linked to")
	}
}

// ---- the way back after a lapse -----------------------------------------------

func TestLapseReturnIsAllOrNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		required bool
		table    string
		event    string
		column   string
	}{
		"a passkey cannot be removed":      {false, core.CollectionNameWebAuthnCredentials, "DELETE", ""},
		"the phone proof cannot go":        {false, core.CollectionNameSMSOTPProofs, "DELETE", ""},
		"the account cannot be saved":      {false, "users", "UPDATE", ""},
		"the used link cannot be restored": {true, core.CollectionNameExternalAuths, "INSERT", ""},
		"the membership cannot come back":  {false, core.CollectionNameOrgMembers, "UPDATE", "status"},
	} {
		t.Run(name, func(t *testing.T) {
			env, u := newLapsedPhoneEnv(t, tc.required, "2000-01-01 00:00:00.000Z")
			env.seedPasskey(t, u)
			env.exec(t, "UPDATE {{users}} SET [[verified]]=FALSE WHERE [[id]]={:id}", dbx.Params{"id": u.Id})
			addLink(t, env.app, u, "sso:"+covConn, "sub-ann@"+covDomain)
			tests.BlockWrites(t, env.app, "no_return", tc.table, tc.event, tc.column)

			if _, err := env.login("ann@" + covDomain); err == nil {
				t.Fatal("came back")
			}

			m, err := core.FindOrgMember(env.app, covOrg, u.Id)
			if err != nil || m.GetString("status") != "suspended" {
				t.Fatalf("membership: %v %v", m, err)
			}

			fresh, _ := env.app.FindRecordById("users", u.Id)
			if !fresh.ValidatePassword("password123") || fresh.GetString("phone") != lapsePhone || fresh.Verified() {
				t.Error("the account was half cleaned")
			}

			if n := env.passkeys(t, u); n != 1 {
				t.Errorf("%d passkeys", n)
			}

			if links, _ := env.app.FindAllExternalAuthsByRecord(fresh); len(links) != 1 {
				t.Errorf("%d links", len(links))
			}
		})
	}
}

// ---- the sign-in code and the callback -----------------------------------------

func sha(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func (env *covEnv) flowRow(t *testing.T, user *core.Record, data map[string]any) *core.Record {
	t.Helper()

	base := map[string]any{"connection": covConn, "phase": "done", "codeHash": sha("code"), "bindHash": sha("bind"),
		"recordRef": user.Id, "collectionRef": user.Collection().Id, "expires": ago(-time.Hour), "nonce": "proof"}
	for k, v := range data {
		base[k] = v
	}

	return env.row(t, core.CollectionNameSSOFlows, base)
}

func TestExchangeRefusesAndKeepsNothingUsable(t *testing.T) {
	for name, tc := range map[string]struct {
		data     map[string]any
		code     string
		breakIt  func(t *testing.T, env *covEnv, user *core.Record)
		wantCode string
	}{
		"no code":     {code: "", wantCode: "invalid_code"},
		"a long code": {code: strings.Repeat("x", 201), wantCode: "invalid_code"},
		"the code cannot be spent": {code: "code", wantCode: "unavailable",
			breakIt: func(t *testing.T, env *covEnv, _ *core.Record) {
				tests.BlockWrites(t, env.app, "no_spend", core.CollectionNameSSOFlows, "DELETE", "")
			}},
		"the collection is gone": {code: "code", data: map[string]any{"collectionRef": "nosuchcollect01"}, wantCode: "invalid_code"},
		"the account is gone":    {code: "code", data: map[string]any{"recordRef": "nosuchaccount01"}, wantCode: "invalid_code"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newCovEnv(t)
			u := env.seedUser(t, "a@"+covDomain, true)
			env.flowRow(t, u, tc.data)

			if tc.breakIt != nil {
				tc.breakIt(t, env, u)
			}

			got, proof, err := sso.Exchange(env.app, tc.code, "bind")
			if e, ok := sso.AsError(err); got != nil || proof != "" || !ok || e.Code != tc.wantCode {
				t.Fatalf("got %v %q %v", got, proof, err)
			}
		})
	}
}

func TestCallbackRefusesAConnectionThatWasTurnedOff(t *testing.T) {
	env := newCovEnv(t)
	env.connectionRecord(t, map[string]any{"enabled": false})
	u := env.seedUser(t, "a@"+covDomain, true)
	env.flowRow(t, u, map[string]any{"phase": "pending", "stateHash": sha("state")})

	res := sso.Callback(env.app, context.Background(), sso.CallbackInput{
		BindValue: "bind", Method: "GET", Query: url.Values{"state": {"state"}, "code": {"c"}}, IP: "192.0.2.1",
	})

	if res.Err == nil || res.Err.Code != "unknown_connection" || res.Code != "" {
		t.Fatalf("got %+v", res)
	}
}

// ---- keys ------------------------------------------------------------------------

func TestSAMLKeyStepsReportFaultsAndRefusals(t *testing.T) {
	env := newCovEnv(t)

	t.Run("no such connection", func(t *testing.T) {
		if _, err := sso.ChangeSAMLKeys(env.app, context.Background(), "nosuchconnect01", sso.SAMLKeysRetire); err == nil {
			t.Fatal("accepted")
		}
	})

	rec := env.connectionRecord(t, nil)

	t.Run("not a SAML connection", func(t *testing.T) {
		_, err := sso.ChangeSAMLKeys(env.app, context.Background(), rec.Id, sso.SAMLKeysRetire)
		if e, ok := sso.AsError(err); !ok || e.Code != "invalid_connection" {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("stored keys that are not keys", func(t *testing.T) {
		env.exec(t, "UPDATE {{_ssoConnections}} SET [[type]]='saml', [[samlKeys]]='plainsecretjunk'", nil)

		fresh := env.reload(t, rec)
		_, err := sso.SAMLKeys(env.app, fresh)
		if err == nil || strings.Contains(err.Error(), "plainsecretjunk") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestSAMLKeyChangesThatCannotBeStoredChangeNothing(t *testing.T) {
	t.Setenv("pb_test_env", "0123456789abcdef0123456789abcdef")

	env := newCovEnv(t)
	rec := env.connectionRecord(t, map[string]any{"type": "saml"})

	if _, err := sso.ChangeSAMLKeys(env.app, context.Background(), rec.Id, sso.SAMLKeysCreate); err != nil {
		t.Fatal(err)
	}

	before := env.reload(t, rec).GetString("samlKeys")
	tests.BlockWrites(t, env.app, "no_keys", core.CollectionNameSSOConnections, "UPDATE", "samlKeys")

	if _, err := sso.ChangeSAMLKeys(env.app, context.Background(), rec.Id, sso.SAMLKeysRotate); err == nil {
		t.Fatal("reported a rotation that was not stored")
	}

	if env.reload(t, rec).GetString("samlKeys") != before || env.audits(t, core.AuditActionSSOSAMLKeys) != 1 {
		t.Error("something was stored or audited")
	}
}

func TestEnsureAndSealSAMLKeysRefusals(t *testing.T) {
	env := newCovEnv(t) // no settings encryption key

	col, err := env.app.FindCollectionByNameOrId(core.CollectionNameSSOConnections)
	if err != nil {
		t.Fatal(err)
	}

	fresh := core.NewRecord(col)
	signing := &sso.Connection{Type: "saml", Config: map[string]any{"signRequests": true}}

	err = sso.EnsureSAMLKeys(env.app, fresh, signing)
	if e, ok := sso.AsError(err); !ok || e.Code != "saml_keys_unsealed" || fresh.GetString("samlKeys") != "" {
		t.Errorf("turning signing on: %v", err)
	}

	// stored with signing already on, and no keys: none are made unsealed
	stored := env.connectionRecord(t, map[string]any{"type": "saml", "config": map[string]any{"signRequests": true}})

	err = sso.EnsureSAMLKeys(env.app, stored, signing)
	if e, ok := sso.AsError(err); !ok || e.Code != "saml_keys_unsealed" || stored.GetString("samlKeys") != "" {
		t.Errorf("an option that was on already: %v", err)
	}
}
