package apis_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/router"
)

// Fork-local: what the page /account/delete refuses.

func TestHostedErasureStartRefusals(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)

	root, err := env.app.FindFirstRecordByFilter(core.CollectionNameSuperusers, "id != ''")
	if err != nil {
		t.Fatal(err)
	}

	locked := env.person(t, "locked@example.com", "sub-locked")

	bans, _ := env.app.FindCollectionByNameOrId(core.CollectionNameBans)
	ban := core.NewRecord(bans)
	ban.Load(map[string]any{"collectionRef": locked.Collection().Id, "recordRef": locked.Id, "reason": "abuse"})

	if err := env.app.SaveNoValidate(ban); err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		in   apis.HostedErasureStart
		code string
	}{
		"a superuser":    {apis.HostedErasureStart{Subject: root}, core.ErasureCodeForbidden},
		"a banned one":   {apis.HostedErasureStart{Subject: locked}, core.ErasureCodeForbidden},
		"a huge state":   {apis.HostedErasureStart{Subject: env.user, State: strings.Repeat("x", 5000)}, "invalid_state"},
		"an ordinary go": {apis.HostedErasureStart{Subject: env.user}, ""},
	} {
		req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/", nil)
		_, err := apis.StartHostedErasure(&core.RequestEvent{App: env.app, Event: router.Event{Request: req}}, c.in)

		var ee *core.ErasureError
		if code := ""; errors.As(err, &ee) {
			code = ee.Code
			if code != c.code {
				t.Errorf("%s: %q, want %q", name, code, c.code)
			}
		} else if err != nil || c.code != "" {
			t.Errorf("%s: %v, want %q", name, err, c.code)
		}
	}
}

func TestHostedErasurePageRefusesWhatTheAccountDoesNotHave(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	// Apple and a password; no passkey, no emailed codes, no other provider
	env.passwordAuth(t, true)

	for _, x := range []struct {
		path string
		more map[string]any
		code string
	}{
		{"account-deletion/passkey/begin", nil, "passkey"},
		{"account-deletion/passkey/finish", map[string]any{"sessionToken": "unknown"}, "passkey"},
		{"account-deletion/code/send", nil, "code"},
		{"account-deletion/code", map[string]any{"code": "00000000"}, "code"},
		{"account-deletion/provider", map[string]any{"provider": "google"}, "provider"},
		{"oauth2-same-window/erasure", map[string]any{"state": "unknown"}, "provider"},
		{"account-deletion/password", map[string]any{"password": ""}, "password"},
		{"account-deletion/confirm", nil, "proof_expired"},
	} {
		if out, code := env.call(t, c, x.path, ref, x.more); code != x.code {
			t.Errorf("%s: %q, want %q (%v)", x.path, code, x.code, out)
		}
	}

	if env.app.TestMailer.TotalSend() != 0 || env.requests(t) != 0 || env.status(t, token) != "waiting" {
		t.Fatalf("a refusal had an effect: status %q", env.status(t, token))
	}

	if s := env.status(t, "0123456789012345678901234567890123456789"); s != http.StatusText(http.StatusNotFound) {
		t.Fatalf("an unknown status token: %q", s)
	}

	if status, _, _ := env.postJSON(t, c, "/api/account-deletion/state", map[string]any{"request": 1}); status != http.StatusGone {
		t.Fatalf("a body of another shape: %d", status)
	}
}

// Losing the address between the proof and the button ends it with a reason.
func TestHostedErasureConfirmSaysWhyItFailed(t *testing.T) {
	t.Parallel()

	env := newHostedErasureEnv(t)
	c := newBrowser(t)
	ref, token := env.begin(t, env.user)
	env.open(t, c, ref)

	if _, code := env.prove(t, c, ref); code != "" {
		t.Fatalf("proof: %q", code)
	}

	if _, err := env.app.NonconcurrentDB().Update("users", dbx.Params{"email": ""}, dbx.HashExp{"id": env.user.Id}).Execute(); err != nil {
		t.Fatal(err)
	}

	out, code := env.call(t, c, "account-deletion/confirm", ref, nil)
	if code != "" || out["result"] != "failed" || out["code"] != core.ErasureCodeNoEmail {
		t.Fatalf("%q %v", code, out)
	}

	env.wantReturn(t, out, "failed")

	if s := env.status(t, token); s != "failed:"+core.ErasureCodeNoEmail || env.requests(t) != 0 || len(env.apple.revocations()) != 0 {
		t.Fatalf("status %q", s)
	}
}
