package mails_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tests"
)

// The result email tells the person to remove the app at Apple themselves,
// but only when Claviger could not.
func TestErasureResultMentionsApple(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	owner := covUser(t, app, "owner@x.test")

	for status, want := range map[string]bool{
		core.ErasureProviderRevoked: false, core.ErasureProviderKept: false, "": false,
		core.ErasureProviderPending: true, core.ErasureProviderFailed: true, core.ErasureProviderNotAvailable: true,
	} {
		for _, retained := range [][]core.ErasureRetained{nil, {{Collection: "registers", Count: 1, Reason: "kept", Code: "register"}}} {
			app.TestMailer.Reset()

			res := &core.ErasureResult{Retained: retained}
			if status != "" {
				res.Providers = []core.ErasureProviderResult{{Provider: "apple", Status: status}}
			}

			if err := mails.SendErasureNotice(app, &core.ErasureNotice{Kind: "result", Recipient: owner, Subject: owner, Result: res}); err != nil {
				t.Fatal(err)
			}

			if got := strings.Contains(app.TestMailer.Messages()[0].HTML, "account.apple.com"); got != want {
				t.Errorf("status %q, %d retained: mentions Apple %v, want %v", status, len(retained), got, want)
			}
		}
	}
}
