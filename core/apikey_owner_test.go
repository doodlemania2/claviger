package core_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// Fork-local (key hardening): a key dies with its owner's token key, and with
// the owner; the manage, provision and phone scopes are for superusers only.

const (
	ownerTestUserId      = "4q1xlclmfloku33"
	ownerTestSuperuserId = "sywbhecnh46rhm0"
)

func mintOwnerKey(t testing.TB, app core.App, owner *core.Record, scopes ...string) (string, *core.Record) {
	t.Helper()

	key, prefix, hash, err := core.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := app.FindCachedCollectionByNameOrId(core.CollectionNameAPIKeys)
	if err != nil {
		t.Fatal(err)
	}
	row := core.NewRecord(keys)
	row.Set("collectionRef", owner.Collection().Id)
	row.Set("recordRef", owner.Id)
	row.Set("name", "owned")
	row.Set("prefix", prefix)
	row.Set("secretHash", hash)
	row.Set("scopes", scopes)
	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}

	return key, row
}

// otherUser returns a users record that is not the owner under test.
func otherUser(t testing.TB, app core.App) *core.Record {
	t.Helper()

	all, err := app.FindAllRecords("users", dbx.Not(dbx.HashExp{"id": ownerTestUserId}))
	if err != nil || len(all) == 0 {
		t.Fatalf("no other user fixture: %v", err)
	}

	return all[0]
}

func keyRevoked(t testing.TB, app core.App, row *core.Record) bool {
	t.Helper()

	fresh, err := app.FindRecordById(core.CollectionNameAPIKeys, row.Id)
	if err != nil {
		t.Fatalf("the key row must still exist: %v", err)
	}

	return fresh.GetBool("revoked")
}

func TestAPIKeysAreRevokedWhenTheTokenKeyChanges(t *testing.T) {
	t.Parallel()

	changes := []struct {
		name       string
		collection string
		id         string
		change     func(r *core.Record)
		revoked    bool
		verified   bool // start from a verified account (the fixture user is unverified)
	}{
		{"password", "users", ownerTestUserId, func(r *core.Record) { r.SetPassword("0987654321") }, true, false},
		{"email", "users", ownerTestUserId, func(r *core.Record) { r.SetEmail("moved@example.com") }, true, false},
		{"explicit refresh", "users", ownerTestUserId, func(r *core.Record) { r.RefreshTokenKey() }, true, false},
		{"superuser password", "_superusers", ownerTestSuperuserId, func(r *core.Record) { r.SetPassword("0987654321") }, true, false},
		// the fixture user is unverified, so this case starts from a verified one: unverifying
		// really changes the field and leaves the token key, and so the keys, alone
		{"unverify", "users", ownerTestUserId, func(r *core.Record) { r.SetVerified(false) }, false, true},
		// the fixture account has OAuth2 links: verifying an unverified account drops them and rotates the key
		{"verify with OAuth2 links", "users", ownerTestUserId, func(r *core.Record) { r.SetVerified(true) }, true, false},
		{"unrelated field", "users", ownerTestUserId, func(r *core.Record) { r.Set("name", "renamed") }, false, false},
	}

	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			app, _ := tests.NewTestApp()
			defer app.Cleanup()

			owner, err := app.FindRecordById(c.collection, c.id)
			if err != nil {
				t.Fatal(err)
			}
			other := otherUser(t, app)

			if c.verified {
				owner.SetVerified(true)
				if err := app.Save(owner); err != nil {
					t.Fatal(err)
				}
				if owner, err = app.FindRecordById(c.collection, c.id); err != nil || !owner.Verified() {
					t.Fatalf("the owner must start verified: %v", err)
				}
			}

			key, row := mintOwnerKey(t, app, owner, core.APIKeyScopeAll)
			_, otherRow := mintOwnerKey(t, app, other, core.APIKeyScopeAll)

			c.change(owner)
			if err := app.Save(owner); err != nil {
				t.Fatal(err)
			}

			if got := keyRevoked(t, app, row); got != c.revoked {
				t.Errorf("revoked = %v, want %v", got, c.revoked)
			}
			if _, _, err := core.AuthenticateAPIKey(app, key); (err != nil) != c.revoked {
				t.Errorf("authenticate error = %v, want failure %v", err, c.revoked)
			}
			if keyRevoked(t, app, otherRow) {
				t.Error("the key of another account was revoked")
			}
		})
	}
}

func TestAPIKeysAreDeletedWithTheirOwner(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner, _ := app.FindRecordById("users", ownerTestUserId)
	other := otherUser(t, app)
	_, row := mintOwnerKey(t, app, owner, core.APIKeyScopeAll)
	_, row2 := mintOwnerKey(t, app, owner, core.APIKeyScopeRead)
	_, otherRow := mintOwnerKey(t, app, other, core.APIKeyScopeAll)

	if err := app.Delete(owner); err != nil {
		t.Fatal(err)
	}

	for _, r := range []*core.Record{row, row2} {
		if _, err := app.FindRecordById(core.CollectionNameAPIKeys, r.Id); err == nil {
			t.Error("a key of a deleted owner survived")
		}
	}
	if _, err := app.FindRecordById(core.CollectionNameAPIKeys, otherRow.Id); err != nil {
		t.Errorf("the key of another account was deleted: %v", err)
	}
}

func TestAPIKeyRevokeFailureFailsTheTokenKeyChange(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner, _ := app.FindRecordById("users", ownerTestUserId)
	key, row := mintOwnerKey(t, app, owner, core.APIKeyScopeAll)
	oldKey := owner.TokenKey()
	oldEmail := owner.Email()

	release := tests.BlockWrites(t, app, "block_key_revoke", core.CollectionNameAPIKeys, "UPDATE", "")

	owner.SetPassword("0987654321")
	owner.SetEmail("moved@example.com")
	if err := app.Save(owner); err == nil {
		t.Fatal("the save must fail when the keys cannot be revoked")
	}

	fresh, _ := app.FindRecordById("users", ownerTestUserId)
	if fresh.TokenKey() != oldKey || fresh.Email() != oldEmail {
		t.Error("a failed revoke left the account changed")
	}
	if keyRevoked(t, app, row) {
		t.Error("the key was revoked although the save failed")
	}
	release()
	if _, _, err := core.AuthenticateAPIKey(app, key); err != nil {
		t.Errorf("the key must still work: %v", err)
	}
}

func TestAPIKeyOrphansOfADeletedOwnerAreIgnored(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner, _ := app.FindRecordById("users", ownerTestUserId)
	key, _ := mintOwnerKey(t, app, owner, core.APIKeyScopeAll)

	// an orphan as the old code left them: the owner row goes, the key row stays
	if _, err := app.DB().NewQuery("DELETE FROM {{users}} WHERE [[id]] = {:id}").Bind(dbx.Params{"id": owner.Id}).Execute(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := core.AuthenticateAPIKey(app, key); err == nil {
		t.Error("a key of a deleted owner authenticates")
	}
}

func TestDeleteOrphanAPIKeys(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	gone, _ := app.FindRecordById("users", ownerTestUserId)
	kept := otherUser(t, app)
	_, orphan := mintOwnerKey(t, app, gone, core.APIKeyScopeAll)
	_, live := mintOwnerKey(t, app, kept, core.APIKeyScopeAll)

	// a row whose owner collection is gone altogether
	su, _ := app.FindRecordById("_superusers", ownerTestSuperuserId)
	_, stray := mintOwnerKey(t, app, su, core.APIKeyScopeAll)
	stray.Set("collectionRef", "no_such_collection")
	if err := app.Save(stray); err != nil {
		t.Fatal(err)
	}

	// the owner row goes without its hooks, as it did before they existed
	if _, err := app.DB().NewQuery("DELETE FROM {{users}} WHERE [[id]] = {:id}").Bind(dbx.Params{"id": gone.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	if err := app.DeleteOrphanAPIKeys(); err != nil {
		t.Fatal(err)
	}

	for _, r := range []*core.Record{orphan, stray} {
		if _, err := app.FindRecordById(core.CollectionNameAPIKeys, r.Id); err == nil {
			t.Errorf("the orphan %s survived", r.Id)
		}
	}
	if _, err := app.FindRecordById(core.CollectionNameAPIKeys, live.Id); err != nil {
		t.Errorf("a live key was deleted: %v", err)
	}
}

// the revoke and delete helpers match the collection id, so a row that holds
// the collection name would outlive every revoke: it must not authenticate
func TestAPIKeyWithACollectionNameRefDoesNotAuthenticate(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner, _ := app.FindRecordById("users", ownerTestUserId)
	key, row := mintOwnerKey(t, app, owner, core.APIKeyScopeAll)

	if _, _, err := core.AuthenticateAPIKey(app, key); err != nil {
		t.Fatalf("the key with the collection id must work: %v", err)
	}

	row.Set("collectionRef", owner.Collection().Name)
	if err := app.Save(row); err != nil {
		t.Fatal(err)
	}

	if _, _, err := core.AuthenticateAPIKey(app, key); err == nil {
		t.Error("a key that names its owner collection by name authenticates")
	}
}

// the whole job runs in one transaction: a failure part way leaves every row,
// and a collection created while it runs is judged by the database when the
// last statement runs, not by a list read at the start
func TestDeleteOrphanAPIKeysIsOneTransaction(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	gone, _ := app.FindRecordById("users", ownerTestUserId)
	_, orphan := mintOwnerKey(t, app, gone, core.APIKeyScopeAll)

	su, _ := app.FindRecordById("_superusers", ownerTestSuperuserId)
	_, stray := mintOwnerKey(t, app, su, core.APIKeyScopeAll)
	stray.Set("collectionRef", "no_such_collection")
	if err := app.Save(stray); err != nil {
		t.Fatal(err)
	}

	if _, err := app.DB().NewQuery("DELETE FROM {{users}} WHERE [[id]] = {:id}").Bind(dbx.Params{"id": gone.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	// the row of a missing collection is the last one the job deletes
	app.OnRecordDeleteExecute(core.CollectionNameAPIKeys).BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Id == stray.Id {
			return errors.New("injected failure")
		}

		return e.Next()
	})

	if err := app.DeleteOrphanAPIKeys(); err == nil {
		t.Fatal("the injected failure must surface")
	}

	for _, r := range []*core.Record{orphan, stray} {
		if _, err := app.FindRecordById(core.CollectionNameAPIKeys, r.Id); err != nil {
			t.Errorf("a failed run must leave %s in place: %v", r.Id, err)
		}
	}
}

// The owner hook takes the owner row lock before its first read of the stored
// token key: on MySQL/MariaDB (REPEATABLE READ) that read fixes the snapshot, and
// a key a concurrent SaveForOwner committed after it would escape the revoke.
// The engine behaviour cannot be asserted without a server; the order of the
// statements can.
func TestOwnerHookLocksTheRowBeforeReadingTheStoredKey(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	owner, err := app.FindRecordById("users", ownerTestUserId)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var log []string
	record := func(sql string) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, sql)
	}

	db := app.NonconcurrentDB().(*dbx.DB)
	prevQuery, prevExec := db.QueryLogFunc, db.ExecLogFunc
	db.QueryLogFunc = func(ctx context.Context, d time.Duration, sql string, rows *sql.Rows, err error) {
		record(sql)
		if prevQuery != nil {
			prevQuery(ctx, d, sql, rows, err)
		}
	}
	db.ExecLogFunc = func(ctx context.Context, d time.Duration, sql string, res sql.Result, err error) {
		record(sql)
		if prevExec != nil {
			prevExec(ctx, d, sql, res, err)
		}
	}

	owner.Set("name", "renamed")
	if err := app.Save(owner); err != nil {
		t.Fatal(err)
	}

	lockAt, readAt := -1, -1
	for i, q := range log {
		switch {
		case lockAt < 0 && strings.HasPrefix(q, "UPDATE {{users}} SET [[tokenKey]] = [[tokenKey]]"):
			lockAt = i
		case readAt < 0 && strings.HasPrefix(q, "SELECT [[tokenKey]] FROM {{users}}"):
			readAt = i
		}
	}

	if lockAt < 0 || readAt < 0 {
		t.Fatalf("expected the lock and the stored-key read in the log (lock %d, read %d): %v", lockAt, readAt, log)
	}
	if lockAt > readAt {
		t.Errorf("the stored key was read (statement %d) before the row lock (statement %d)", readAt, lockAt)
	}
}

// newDisposableAuthRecord creates an auth collection nothing references, with one record.
func newDisposableAuthRecord(t testing.TB, app core.App) (*core.Collection, *core.Record) {
	t.Helper()

	c := core.NewAuthCollection("disposable")
	if err := app.Save(c); err != nil {
		t.Fatal(err)
	}
	r := core.NewRecord(c)
	r.SetEmail("gone@example.com")
	r.SetPassword("1234567890")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	return c, r
}

// Deleting an auth collection deletes the keys of its records in the same
// transaction, so a collection re-imported under the same ids cannot revive them.
func TestAPIKeysAreDeletedWithTheirOwnerCollection(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	c, gone := newDisposableAuthRecord(t, app)
	other, _ := app.FindRecordById("users", ownerTestUserId)
	_, row := mintOwnerKey(t, app, gone, core.APIKeyScopeAll)
	_, otherRow := mintOwnerKey(t, app, other, core.APIKeyScopeAll)

	if err := app.Delete(c); err != nil {
		t.Fatal(err)
	}

	if _, err := app.FindRecordById(core.CollectionNameAPIKeys, row.Id); err == nil {
		t.Error("the key of a deleted collection survived")
	}
	if _, err := app.FindRecordById(core.CollectionNameAPIKeys, otherRow.Id); err != nil {
		t.Errorf("the key of another collection was deleted: %v", err)
	}
}

// a failing key delete fails the collection delete (fail closed)
func TestCollectionDeleteFailsWhenTheKeysCannotBeDeleted(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	c, gone := newDisposableAuthRecord(t, app)
	_, row := mintOwnerKey(t, app, gone, core.APIKeyScopeAll)

	app.OnRecordDelete(core.CollectionNameAPIKeys).BindFunc(func(e *core.RecordEvent) error {
		return errors.New("forced")
	})

	if err := app.Delete(c); err == nil {
		t.Fatal("expected the collection delete to fail")
	}
	if _, err := app.FindCollectionByNameOrId("disposable"); err != nil {
		t.Errorf("the collection must still exist: %v", err)
	}
	if _, err := app.FindRecordById(core.CollectionNameAPIKeys, row.Id); err != nil {
		t.Errorf("the key must still exist: %v", err)
	}
}
