package mails_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tests"
)

func covUser(t *testing.T, app core.App, email string) *core.Record {
	t.Helper()

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	if email != "" {
		u.SetEmail(email)
	}

	u.SetPassword("password123")

	if err := app.Save(u); err != nil {
		t.Fatal(err)
	}

	return u
}

func TestSendPasskeyAddedNotice(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	owner := covUser(t, app, "owner@x.test")

	t.Run("named passkey is escaped and listed", func(t *testing.T) {
		app.TestMailer.Reset()

		if err := mails.SendPasskeyAddedNotice(app, owner, "Pat's <b>laptop</b>"); err != nil {
			t.Fatal(err)
		}

		if app.TestMailer.TotalSend() != 1 {
			t.Fatalf("sent %d mails", app.TestMailer.TotalSend())
		}

		m := app.TestMailer.Messages()[0]
		if len(m.To) != 1 || m.To[0].Address != "owner@x.test" {
			t.Fatalf("recipient %v", m.To)
		}

		if m.Subject == "" || strings.Contains(m.Subject, "{") {
			t.Errorf("unresolved subject %q", m.Subject)
		}

		if strings.Contains(m.HTML, "<b>laptop</b>") || !strings.Contains(m.HTML, "&lt;b&gt;laptop&lt;/b&gt;") {
			t.Errorf("the passkey name must be HTML-escaped:\n%s", m.HTML)
		}

		if strings.Contains(m.HTML, "{PASSKEY}") || strings.Contains(m.HTML, "<a ") {
			t.Errorf("placeholder left or link present:\n%s", m.HTML)
		}
	})

	t.Run("unnamed passkey omits the name line", func(t *testing.T) {
		app.TestMailer.Reset()

		if err := mails.SendPasskeyAddedNotice(app, owner, ""); err != nil {
			t.Fatal(err)
		}

		if app.TestMailer.TotalSend() != 1 {
			t.Fatal("expected one mail")
		}

		unnamed := app.TestMailer.Messages()[0].HTML

		app.TestMailer.Reset()
		_ = mails.SendPasskeyAddedNotice(app, owner, "Key")
		named := app.TestMailer.Messages()[0].HTML

		if len(named) <= len(unnamed) {
			t.Errorf("the named variant must carry the extra line (%d <= %d)", len(named), len(unnamed))
		}
	})

	t.Run("no email address sends nothing", func(t *testing.T) {
		app.TestMailer.Reset()

		noEmail := core.NewRecord(owner.Collection())

		if err := mails.SendPasskeyAddedNotice(app, noEmail, "Key"); err != nil {
			t.Fatal(err)
		}

		if app.TestMailer.TotalSend() != 0 {
			t.Error("a record without an email must not be mailed")
		}
	})
}

func TestSendOrgMemberAddedNotice(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	orgs, _ := app.FindCollectionByNameOrId(core.CollectionNameOrgs)
	org := core.NewRecord(orgs)
	org.Set("name", "St <i>Mark</i>")
	org.Set("slug", "stmark-added")

	if err := app.Save(org); err != nil {
		t.Fatal(err)
	}

	person := covUser(t, app, "person@x.test")

	t.Run("names the org and who added, no link", func(t *testing.T) {
		app.TestMailer.Reset()

		err := mails.SendOrgMemberAddedNotice(app, &core.OrgMemberAddedNotice{Org: org, Person: person, AddedBy: "Pat <b>"})
		if err != nil {
			t.Fatal(err)
		}

		if app.TestMailer.TotalSend() != 1 {
			t.Fatalf("sent %d", app.TestMailer.TotalSend())
		}

		m := app.TestMailer.Messages()[0]
		if len(m.To) != 1 || m.To[0].Address != "person@x.test" {
			t.Fatalf("recipient %v", m.To)
		}

		if !strings.Contains(m.HTML, "Pat &lt;b&gt;") || strings.Contains(m.HTML, "Pat <b>") ||
			!strings.Contains(m.HTML, "St &lt;i&gt;Mark&lt;/i&gt;") {
			t.Errorf("org and adder must appear escaped:\n%s", m.HTML)
		}

		if strings.Contains(m.HTML, "<a ") || strings.Contains(m.HTML, "href") {
			t.Errorf("the notice carries no link:\n%s", m.HTML)
		}
	})

	t.Run("unknown adder falls back to the generic word", func(t *testing.T) {
		app.TestMailer.Reset()

		if err := mails.SendOrgMemberAddedNotice(app, &core.OrgMemberAddedNotice{Org: org, Person: person}); err != nil {
			t.Fatal(err)
		}

		m := app.TestMailer.Messages()[0]
		if strings.Contains(m.HTML, "{ADDED_BY}") || strings.Contains(m.HTML, "{") && strings.Contains(m.HTML, "ADDED") {
			t.Errorf("placeholder left:\n%s", m.HTML)
		}
	})

	t.Run("no email address sends nothing", func(t *testing.T) {
		app.TestMailer.Reset()

		err := mails.SendOrgMemberAddedNotice(app, &core.OrgMemberAddedNotice{Org: org, Person: core.NewRecord(person.Collection())})
		if err != nil || app.TestMailer.TotalSend() != 0 {
			t.Errorf("err=%v sent=%d", err, app.TestMailer.TotalSend())
		}
	})

	t.Run("registered as the core notifier", func(t *testing.T) {
		if core.OrgMemberAddedNotifier == nil {
			t.Fatal("notifier not registered")
		}
	})
}
