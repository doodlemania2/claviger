package core_test

import (
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// A takeover whose session revocation cannot be stored fails as a whole.
func TestA2TokenKeyChangeFailsWithTheSessionRevocation(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	u := tkUser(t, app, "owner@x.test")
	if _, err := core.CreateSession(app, u, core.MFAMethodPassword, "", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	stored := u.TokenKey()

	release := tests.BlockWrites(t, app, "a2_sess_block", core.CollectionNameSessions, "UPDATE", "")
	u.RefreshTokenKey()
	err := app.Save(u)
	release()

	if err == nil {
		t.Error("the token key changed although the old sessions could not be revoked")
	}
	if fresh, _ := app.FindRecordById("users", u.Id); fresh.TokenKey() != stored {
		t.Error("a failed save left the new token key behind")
	}

	if err := app.Save(u); err != nil {
		t.Errorf("a retry: %v", err)
	}
}
