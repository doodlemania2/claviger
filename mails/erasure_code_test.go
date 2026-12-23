package mails_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
)

// Fork-local: the code and the reminder of a deletion on the hosted page.

func TestErasureCodeAndReminderInEveryLanguage(t *testing.T) {
	t.Parallel()

	app, user := membersApp(t, true)
	app.Settings().Meta.AppName = `A<b>&"Co`
	app.Settings().Meta.SenderAddress = "noreply@example.com"

	until := time.Date(2031, 2, 3, 23, 30, 0, 0, time.FixedZone("", -5*3600)) // the 4th in UTC

	for _, lang := range []string{"en", "ar", "es", "fr", "ko", "pt-BR", "tl", "vi", "zh-Hans"} {
		user.Set("lang", lang)

		for name, c := range map[string]struct {
			send func() error
			says string
		}{
			"code":     {func() error { return mails.SendErasureCode(app, user, "01234567") }, "<strong>01234567</strong>"},
			"reminder": {func() error { return mails.SendErasureReminder(app, user, until) }, "2031-02-04"},
		} {
			app.TestMailer.Reset()

			if err := c.send(); err != nil {
				t.Fatalf("%s %s: %v", lang, name, err)
			}

			m := app.TestMailer.LastMessage()

			if len(m.To) != 1 || m.To[0].Address != user.Email() || m.From.Address != "noreply@example.com" {
				t.Errorf("%s %s: from %v to %v", lang, name, m.From, m.To)
			}

			if !strings.Contains(m.HTML, c.says) || lang != "en" && !strings.Contains(m.HTML, `lang="`+lang+`"`) {
				t.Errorf("%s %s: %s", lang, name, m.HTML)
			}

			// the name is text: escaped in the body, plain in the subject
			if strings.Contains(m.HTML, "A<b>") || !strings.Contains(m.HTML, "A&lt;b&gt;&amp;") || !strings.Contains(m.Subject, `A<b>&"Co`) {
				t.Errorf("%s %s: the app name: %q %s", lang, name, m.Subject, m.HTML)
			}

			if strings.ContainsAny(m.Subject, "{}") || strings.Contains(m.HTML, "{APP_NAME}") || strings.Contains(m.HTML, "{CODE}") || strings.Contains(m.HTML, "email.erasure") {
				t.Errorf("%s %s: something is not filled in: %q %s", lang, name, m.Subject, m.HTML)
			}
		}
	}
}

func TestErasureCodeIsNoSignInCodeAndTheReminderHasNoLink(t *testing.T) {
	t.Parallel()

	app, user := membersApp(t, true)

	if err := core.ErasureCodeNotifier(app, user, `<img src=x>`); err != nil {
		t.Fatal(err)
	}

	if m := app.TestMailer.LastMessage(); strings.Contains(m.HTML, "<img") || strings.Contains(m.Subject, "img") || !strings.Contains(strings.ToLower(m.Subject+m.HTML), "delet") {
		t.Fatalf("%q %s", m.Subject, m.HTML)
	}

	if err := core.ErasureReminderNotifier(app, user, time.Now()); err != nil {
		t.Fatal(err)
	}

	// a link in it would invite phishing copies, and none is needed
	if m := app.TestMailer.LastMessage(); strings.Contains(m.HTML, "token=") || strings.Contains(m.HTML, "/account/") || !strings.Contains(m.HTML, "sign in again") {
		t.Fatalf("%q %s", m.Subject, m.HTML)
	}
}

func TestErasureCodeReportsAFailedEmail(t *testing.T) {
	t.Parallel()

	app, user := membersApp(t, true)
	down := errors.New("the mail server is down")

	app.OnMailerSend().BindFunc(func(*core.MailerEvent) error { return down })

	if err := mails.SendErasureCode(app, user, "01234567"); !errors.Is(err, down) {
		t.Fatalf("got %v", err)
	}
}
