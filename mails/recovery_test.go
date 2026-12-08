package mails_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tests"
)

func TestRecoveryNoticeAndLinks(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	app.Settings().Meta.AppURL = "https://id.example.test/"

	orgs, _ := app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	org := core.NewRecord(orgs)
	org.Set("name", "St Mark")
	org.Set("slug", "stmark-recovery")

	if err := app.Save(org); err != nil {
		t.Fatal(err)
	}

	users, _ := app.FindCollectionByNameOrId("users")
	target := core.NewRecord(users)
	target.SetEmail("target@x.test")
	target.SetPassword("password123")

	if err := app.Save(target); err != nil {
		t.Fatal(err)
	}

	// The report token rides in the fragment, never in the path or query.
	if got, want := mails.RecoveryReportURL(app, "tok123"), "https://id.example.test/recovery#report=tok123"; got != want {
		t.Fatalf("RecoveryReportURL = %q, want %q", got, want)
	}

	if got, want := mails.InvitationURL(app, "inv9"), "https://id.example.test/orgs/invite/inv9"; got != want {
		t.Fatalf("InvitationURL = %q, want %q", got, want)
	}

	at := time.Date(2026, 12, 7, 18, 5, 0, 0, time.UTC)

	app.TestMailer.Reset()

	if err := mails.SendRecoveryNotice(app, org, target, at, "tok123"); err != nil {
		t.Fatal(err)
	}

	if n := app.TestMailer.TotalSend(); n != 1 {
		t.Fatalf("sent %d messages, want 1", n)
	}

	msg := app.TestMailer.LastMessage()
	if len(msg.To) != 1 || msg.To[0].Address != "target@x.test" {
		t.Fatalf("To = %v", msg.To)
	}

	for _, want := range []string{"recovery#report=tok123", "18:05 UTC on 7 December 2026"} {
		if !strings.Contains(msg.HTML, want) {
			t.Fatalf("notice HTML lacks %q:\n%s", want, msg.HTML)
		}
	}

	if msg.Subject == "" {
		t.Fatal("empty subject")
	}

	// The SMS forms name the org and carry the page link; neither carries a code.
	link := mails.RecoveryLinkSMS(app, org, target)
	if !strings.Contains(link, "St Mark") || !strings.Contains(link, "https://id.example.test/recovery") {
		t.Fatalf("RecoveryLinkSMS = %q", link)
	}

	notice := mails.RecoveryNoticeSMS(app, org, target, at, "tok123")
	if !strings.Contains(notice, "18:05 UTC") || !strings.Contains(notice, "recovery#report=tok123") {
		t.Fatalf("RecoveryNoticeSMS = %q", notice)
	}

	// No email address: nothing is sent and it is not an error (the SMS path covers it).
	phoneOnly := core.NewRecord(users)
	phoneOnly.SetPassword("password123")

	app.TestMailer.Reset()

	if err := mails.SendRecoveryNotice(app, org, phoneOnly, at, "tok123"); err != nil {
		t.Fatalf("no-email target: %v", err)
	}

	if n := app.TestMailer.TotalSend(); n != 0 {
		t.Fatalf("no-email target got %d messages", n)
	}
}
