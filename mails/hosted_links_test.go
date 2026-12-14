package mails_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tests"
)

// fork-local: app users' confirm links open the hosted pages, superusers' the admin UI
func TestConfirmLinksOpenTheHostedPages(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}

	send := map[string]func(*core.Record) error{
		"confirm-password-reset": func(r *core.Record) error { return mails.SendRecordPasswordReset(app, r) },
		"confirm-verification":   func(r *core.Record) error { return mails.SendRecordVerification(app, r) },
		"confirm-email-change":   func(r *core.Record) error { return mails.SendRecordChangeEmail(app, r, "new@example.com") },
		"confirm-passkey-reset":  func(r *core.Record) error { return mails.SendRecordPasskeyReset(app, r) },
	}

	for kind, fn := range send {
		if err := fn(user); err != nil {
			t.Fatal(err)
		}
		html := app.TestMailer.LastMessage().HTML
		if !strings.Contains(html, app.Settings().Meta.AppURL+"/auth/"+kind+"/") || strings.Contains(html, "/_/#/") {
			t.Fatalf("%s: the link does not open the hosted page:\n%s", kind, html)
		}
	}

	// a stored template that is a copy of the old default is rewritten too
	col, _ := app.FindCollectionByNameOrId("users")
	col.ResetPasswordTemplate.Body = `<a href="{APP_URL}/_/#/auth/confirm-password-reset/{TOKEN}">x</a>`
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}
	user, _ = app.FindAuthRecordByEmail("users", "test@example.com")
	if err := mails.SendRecordPasswordReset(app, user); err != nil {
		t.Fatal(err)
	}
	if html := app.TestMailer.LastMessage().HTML; !strings.Contains(html, "/auth/confirm-password-reset/") || strings.Contains(html, "/_/#/") {
		t.Fatalf("custom template: %s", html)
	}

	// the same for a stored copy of the old passkey reset default
	col.PasskeyResetTemplate.Body = `<a href="{APP_URL}/_/#/auth/confirm-passkey-reset/{TOKEN}">x</a>`
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}
	user, _ = app.FindAuthRecordByEmail("users", "test@example.com")
	if err := mails.SendRecordPasskeyReset(app, user); err != nil {
		t.Fatal(err)
	}
	if html := app.TestMailer.LastMessage().HTML; !strings.Contains(html, "/auth/confirm-passkey-reset/") || strings.Contains(html, "/_/#/") {
		t.Fatalf("custom passkey reset template: %s", html)
	}

	// superusers keep the admin UI
	su, err := app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := mails.SendRecordPasswordReset(app, su); err != nil {
		t.Fatal(err)
	}
	if html := app.TestMailer.LastMessage().HTML; !strings.Contains(html, "/_/#/auth/confirm-password-reset/") {
		t.Fatalf("superuser: %s", html)
	}

	if err := mails.SendRecordPasskeyReset(app, su); err != nil {
		t.Fatal(err)
	}
	if html := app.TestMailer.LastMessage().HTML; !strings.Contains(html, "/_/#/auth/confirm-passkey-reset/") {
		t.Fatalf("superuser passkey reset: %s", html)
	}
}
