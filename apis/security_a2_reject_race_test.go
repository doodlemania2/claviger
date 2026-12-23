package apis_test

import (
	"net/http/httptest"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/router"
)

// Security audit 2, A2-1: a confirmation that commits after the rejection read the
// account, and before its transaction, wins. Confirming does not change the token
// key, so the key alone does not show it.
func TestA2RejectVerificationLosesToAConfirmation(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	read := func() *core.Record {
		t.Helper()

		r, err := app.FindAuthRecordByEmail("users", "test@example.com")
		if err != nil {
			t.Fatal(err)
		}

		return r
	}

	// (a linked identity would rotate the token key at the confirmation)
	links, err := app.FindAllExternalAuthsByRecord(read())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if err := app.Delete(l); err != nil {
			t.Fatal(err)
		}
	}

	stale := read()
	if stale.Verified() {
		t.Fatal("the fixture account must be unverified")
	}

	confirmed := read()
	confirmed.SetVerified(true)
	if err := app.Save(confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.TokenKey() != stale.TokenKey() {
		t.Fatal("the token key changed, so this tests nothing")
	}

	req := httptest.NewRequest("POST", "/", nil)
	e := &core.RequestEvent{App: app, Event: router.Event{Request: req, Response: httptest.NewRecorder()}}
	if err := apis.TakeOverByRejectionForTest(e, stale); err == nil {
		t.Error("the rejection went through on a confirmed account")
	}

	if after := read(); !after.ValidatePassword("1234567890") || after.TokenKey() != confirmed.TokenKey() {
		t.Error("the confirmed account was emptied")
	}
}
