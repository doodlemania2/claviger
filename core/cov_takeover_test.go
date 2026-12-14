package core_test

import (
	"context"
	"errors"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/router"
)

// Changed-line coverage of the takeover clean-up (TDP-1047): what is removed
// from an account someone else pre-registered, and that other accounts keep
// theirs.

func tkSeed(t *testing.T, app core.App, collection string, vals map[string]any) *core.Record {
	t.Helper()

	col, err := app.FindCollectionByNameOrId(collection)
	if err != nil {
		t.Fatalf("%s: %v", collection, err)
	}

	r := core.NewRecord(col)
	for k, v := range vals {
		r.Set(k, v)
	}

	if err := app.SaveNoValidate(r); err != nil {
		t.Fatalf("seed %s: %v", collection, err)
	}

	return r
}

func tkUser(t *testing.T, app core.App, email string) *core.Record {
	t.Helper()

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	u.SetEmail(email)
	u.SetPassword("password123")
	if err := app.Save(u); err != nil {
		t.Fatal(err)
	}

	return u
}

// tkCredentials gives the user one row in each credential table and returns the
// table name -> filter column map used to count them.
func tkCredentials(t *testing.T, app core.App, u *core.Record) map[string]string {
	t.Helper()

	ref := func(extra map[string]any) map[string]any {
		m := map[string]any{"collectionRef": u.Collection().Id, "recordRef": u.Id}
		for k, v := range extra {
			m[k] = v
		}

		return m
	}

	tkSeed(t, app, core.CollectionNameExternalAuths, ref(map[string]any{"provider": "google", "providerId": "g-" + u.Id}))
	tkSeed(t, app, core.CollectionNameWebAuthnCredentials, ref(map[string]any{"credentialId": "cred-" + u.Id, "name": "phone"}))
	tkSeed(t, app, core.CollectionNameTOTPs, ref(map[string]any{"secret": "s", "enabled": true}))
	tkSeed(t, app, core.CollectionNameAPIKeys, ref(map[string]any{"name": "key", "prefix": "ck_" + u.Id}))
	tkSeed(t, app, core.CollectionNameOrgMembers, map[string]any{"user": u.Id, "role": "member", "status": "active"})
	tkSeed(t, app, core.CollectionNameRecoveryCodes, map[string]any{"user": u.Id, "note": "vouched"})

	return map[string]string{
		core.CollectionNameExternalAuths:       "recordRef",
		core.CollectionNameWebAuthnCredentials: "recordRef",
		core.CollectionNameTOTPs:               "recordRef",
		core.CollectionNameAPIKeys:             "recordRef",
		core.CollectionNameOrgMembers:          "user",
		core.CollectionNameRecoveryCodes:       "user",
	}
}

func tkCount(t *testing.T, app core.App, table, col, id string) int {
	t.Helper()

	n, err := app.CountRecords(table, dbx.HashExp{col: id})
	if err != nil {
		t.Fatal(err)
	}

	return int(n)
}

func TestRemoveCredentialsForSMSTakeover(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	squatter := tkUser(t, app, "squatter@x.test")
	owner := tkUser(t, app, "owner@x.test")
	cols := tkCredentials(t, app, squatter)
	tkCredentials(t, app, owner)

	if err := core.RemoveCredentialsForSMSTakeover(app, squatter); err != nil {
		t.Fatal(err)
	}

	for table, col := range cols {
		if n := tkCount(t, app, table, col, squatter.Id); n != 0 {
			t.Errorf("%s: %d rows of the taken-over account remain", table, n)
		}

		if n := tkCount(t, app, table, col, owner.Id); n != 1 {
			t.Errorf("%s: the other account has %d rows, want 1", table, n)
		}
	}
}

func TestRemoveSquatterCredentialsKeepsMemberships(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "squatter@x.test")
	cols := tkCredentials(t, app, u)

	if err := core.RemoveSquatterCredentials(app, u); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{core.CollectionNameWebAuthnCredentials, core.CollectionNameTOTPs, core.CollectionNameAPIKeys} {
		if n := tkCount(t, app, table, cols[table], u.Id); n != 0 {
			t.Errorf("%s: %d rows remain", table, n)
		}
	}

	// the external identity and the memberships are not this function's job
	for _, table := range []string{core.CollectionNameExternalAuths, core.CollectionNameOrgMembers, core.CollectionNameRecoveryCodes} {
		if n := tkCount(t, app, table, cols[table], u.Id); n != 1 {
			t.Errorf("%s: %d rows, want 1", table, n)
		}
	}

	if err := core.RemoveSquatterMemberships(app, u); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{core.CollectionNameOrgMembers, core.CollectionNameRecoveryCodes} {
		if n := tkCount(t, app, table, cols[table], u.Id); n != 0 {
			t.Errorf("%s: %d rows remain", table, n)
		}
	}
}

func TestRemoveSquatterCredentialsErrors(t *testing.T) {
	t.Parallel()

	// delete failures
	for i, table := range []string{core.CollectionNameWebAuthnCredentials, core.CollectionNameAPIKeys, core.CollectionNameTOTPs} {
		app, _ := tests.NewTestApp()

		u := tkUser(t, app, "squatter@x.test")
		tkCredentials(t, app, u)

		release := tests.BlockWrites(t, app, "tk_block_"+string(rune('a'+i)), table, "DELETE", "")
		if err := core.RemoveSquatterCredentials(app, u); err == nil {
			t.Errorf("%s: a failed delete was swallowed", table)
		}

		release()
		app.Cleanup()
	}

	// lookup failures: the table is gone
	for _, table := range []string{core.CollectionNameWebAuthnCredentials, core.CollectionNameAPIKeys} {
		app, _ := tests.NewTestApp()

		u := tkUser(t, app, "squatter@x.test")
		if _, err := app.DB().NewQuery("DROP TABLE {{" + table + "}}").Execute(); err != nil {
			t.Fatal(err)
		}

		if err := core.RemoveSquatterCredentials(app, u); err == nil {
			t.Errorf("%s: a failed lookup was swallowed", table)
		}

		app.Cleanup()
	}

	// the row lock fails when the record's collection has no token key
	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	base := core.NewBaseCollection("tk_plain")
	if err := app.Save(base); err != nil {
		t.Fatal(err)
	}

	row := tkSeed(t, app, "tk_plain", nil)
	if err := core.RemoveSquatterCredentials(app, row); err == nil {
		t.Error("the row lock failure was swallowed")
	}
}

func TestRemoveSquatterMembershipsErrors(t *testing.T) {
	t.Parallel()

	for i, table := range []string{core.CollectionNameOrgMembers, core.CollectionNameRecoveryCodes} {
		app, _ := tests.NewTestApp()

		u := tkUser(t, app, "squatter@x.test")
		tkCredentials(t, app, u)

		release := tests.BlockWrites(t, app, "tk_mblock_"+string(rune('a'+i)), table, "DELETE", "")
		if err := core.RemoveSquatterMemberships(app, u); err == nil {
			t.Errorf("%s: a failed delete was swallowed", table)
		}

		release()

		if _, err := app.DB().NewQuery("DROP TABLE {{" + table + "}}").Execute(); err != nil {
			t.Fatal(err)
		}

		if err := core.RemoveSquatterMemberships(app, u); err == nil {
			t.Errorf("%s: a failed lookup was swallowed", table)
		}

		app.Cleanup()
	}
}

func TestRemoveCredentialsForSMSTakeoverErrors(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "squatter@x.test")
	tkCredentials(t, app, u)

	// the external auth delete fails first
	release := tests.BlockWrites(t, app, "tk_ext_block", core.CollectionNameExternalAuths, "DELETE", "")
	if err := core.RemoveCredentialsForSMSTakeover(app, u); err == nil {
		t.Error("a failed external auth delete was swallowed")
	}

	release()

	// then the credentials
	release = tests.BlockWrites(t, app, "tk_cred_block", core.CollectionNameTOTPs, "DELETE", "")
	if err := core.RemoveCredentialsForSMSTakeover(app, u); err == nil {
		t.Error("a failed credential delete was swallowed")
	}

	release()

	// then the memberships
	release = tests.BlockWrites(t, app, "tk_mem_block", core.CollectionNameOrgMembers, "DELETE", "")
	if err := core.RemoveCredentialsForSMSTakeover(app, u); err == nil {
		t.Error("a failed membership delete was swallowed")
	}

	release()
}

func TestSMSOTPSendBudgets(t *testing.T) {
	t.Parallel()

	var c core.SMSOTPConfig
	if c.SendsPerIPHour() != core.DefaultSMSOTPSendsPerIPHour || c.SendsPerHour() != core.DefaultSMSOTPSendsPerHour {
		t.Fatalf("defaults: %d %d", c.SendsPerIPHour(), c.SendsPerHour())
	}

	c.MaxSendsPerIPHour, c.MaxSendsPerHour = -1, -1
	if c.SendsPerIPHour() != 0 || c.SendsPerHour() != 0 {
		t.Fatalf("off: %d %d", c.SendsPerIPHour(), c.SendsPerHour())
	}

	c.MaxSendsPerIPHour, c.MaxSendsPerHour = 7, 9
	if c.SendsPerIPHour() != 7 || c.SendsPerHour() != 9 {
		t.Fatalf("configured: %d %d", c.SendsPerIPHour(), c.SendsPerHour())
	}
}

func TestSMSNumberProofLifecycle(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "a@x.test")
	other := tkUser(t, app, "b@x.test")

	if has, err := core.HasSMSNumberProof(app, u); err != nil || has {
		t.Fatalf("fresh account: %v %v", has, err)
	}

	// idempotent: the second call adds no row
	for range 2 {
		if err := core.RecordSMSNumberProof(app, u); err != nil {
			t.Fatal(err)
		}
	}

	if n := tkCount(t, app, core.CollectionNameSMSOTPProofs, "recordRef", u.Id); n != 1 {
		t.Fatalf("%d proof rows, want 1", n)
	}

	if has, _ := core.HasSMSNumberProof(app, u); !has {
		t.Fatal("the proof was not recorded")
	}

	if has, _ := core.HasSMSNumberProof(app, other); has {
		t.Fatal("another account reads as proved")
	}

	if err := core.DeleteSMSNumberProof(app, u); err != nil {
		t.Fatal(err)
	}

	if has, _ := core.HasSMSNumberProof(app, u); has {
		t.Fatal("the proof survived its deletion")
	}
}

func TestSMSNumberProofErrors(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "a@x.test")

	release := tests.BlockWrites(t, app, "tk_proof_block", core.CollectionNameSMSOTPProofs, "INSERT", "")
	if err := core.RecordSMSNumberProof(app, u); err == nil {
		t.Error("a failed proof insert was swallowed")
	}

	release()

	if _, err := app.DB().NewQuery("DROP TABLE {{" + core.CollectionNameSMSOTPProofs + "}}").Execute(); err != nil {
		t.Fatal(err)
	}

	if _, err := core.HasSMSNumberProof(app, u); err == nil {
		t.Error("a failed count was swallowed")
	}

	if err := core.RecordSMSNumberProof(app, u); err == nil {
		t.Error("RecordSMSNumberProof ignored a failed count")
	}

	if err := core.DeleteSMSNumberProof(app, u); err == nil {
		t.Error("a failed delete was swallowed")
	}
}

func TestSMSOTPHooksForgetProofAndCodes(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	col := smsCollection("sms_hooks")
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(col)
	r.SetEmail("p@x.test")
	r.SetPassword("password123")
	r.Set("phone", "+12125550123")
	r.Set("phoneVerified", true)
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	// replacing a proved number records the proof and clears the flag
	r, _ = app.FindRecordById(col, r.Id)
	r.Set("phone", "+12125550124")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	if fresh, _ := app.FindRecordById(col, r.Id); fresh.GetBool("phoneVerified") {
		t.Error("the verified flag survived a number change")
	}

	if has, _ := core.HasSMSNumberProof(app, r); !has {
		t.Error("replacing a proved number did not record the proof")
	}

	// emptying the number forgets the proof
	r, _ = app.FindRecordById(col, r.Id)
	r.Set("phone", "")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	if has, _ := core.HasSMSNumberProof(app, r); has {
		t.Error("an emptied number kept its proof")
	}

	// deleting the account drops its proof and codes
	if err := core.RecordSMSNumberProof(app, r); err != nil {
		t.Fatal(err)
	}

	tkSeed(t, app, core.CollectionNameSMSOTPs, map[string]any{"collectionRef": col.Id, "recordRef": r.Id})

	if err := app.Delete(r); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{core.CollectionNameSMSOTPProofs, core.CollectionNameSMSOTPs} {
		if n := tkCount(t, app, table, "recordRef", r.Id); n != 0 {
			t.Errorf("%s: %d rows survived the account", table, n)
		}
	}

	// an auth collection without the option and a plain collection pass through
	plain, _ := app.FindCollectionByNameOrId("users")
	p := core.NewRecord(plain)
	p.SetEmail("q@x.test")
	p.SetPassword("password123")
	if err := app.Save(p); err != nil {
		t.Fatal(err)
	}

	p.Set("name", "Q")
	if err := app.Save(p); err != nil {
		t.Fatal(err)
	}

	if err := app.Delete(p); err != nil {
		t.Fatal(err)
	}
}

func TestSMSOTPBootstrapWarningRuns(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	old := smsCollection("sms_old_boot")
	old.SMSOTP.VerifiedField = ""
	if err := app.SaveNoValidate(old); err != nil {
		t.Fatal(err)
	}

	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveForOwnerRefusesATakenOverOwner(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner := tkUser(t, app, "owner@x.test")
	stale, err := app.FindRecordById(owner.Collection(), owner.Id)
	if err != nil {
		t.Fatal(err)
	}

	mk := func() *core.Record {
		col, _ := app.FindCollectionByNameOrId(core.CollectionNameAPIKeys)
		k := core.NewRecord(col)
		k.Set("collectionRef", owner.Collection().Id)
		k.Set("recordRef", owner.Id)
		k.Set("name", "key")
		k.Set("prefix", "ck_own")
		k.Set("secretHash", "h")

		return k
	}

	// an unchanged owner may save the credential
	if err := core.SaveForOwner(app, context.Background(), stale, mk()); err != nil {
		t.Fatal(err)
	}

	if n := tkCount(t, app, core.CollectionNameAPIKeys, "recordRef", owner.Id); n != 1 {
		t.Fatalf("%d keys, want 1", n)
	}

	// a takeover refreshes the token key: the stale request is refused with a 409
	owner.RefreshTokenKey()
	if err := app.Save(owner); err != nil {
		t.Fatal(err)
	}

	err = core.SaveForOwner(app, context.Background(), stale, mk())

	var ae *router.ApiError
	if !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("want a 409, got %v", err)
	}

	if n := tkCount(t, app, core.CollectionNameAPIKeys, "recordRef", owner.Id); n != 1 {
		t.Fatalf("a refused save wrote a key: %d", n)
	}
}
