package mails

import (
	"html"
	"html/template"
	"net/mail"
	"strings"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails/templates"
	"github.com/doodlemania2/claviger/tools/mailer"
)

// Fork-local: the short emails of a deletion on the hosted page /account/delete:
// the code that proves it (it is not a sign-in code, and the email says so) and
// the reminder before the end of the waiting period.

const emailPlaceholderCode = "{CODE}"

func init() {
	core.ErasureCodeNotifier = SendErasureCode
	core.ErasureReminderNotifier = SendErasureReminder
}

// SendErasureCode emails the code in the language of the person.
func SendErasureCode(app core.App, rec *core.Record, code string) error {
	return sendErasureText(app, rec, "email.erasureCode.", map[string]string{emailPlaceholderCode: code},
		[]block{para("intro"), para("code"), italic("fine")})
}

// SendErasureReminder emails that the account is deleted soon. It has no link:
// the one in the first notice still works, and so does signing in.
func SendErasureReminder(app core.App, rec *core.Record, until time.Time) error {
	return sendErasureText(app, rec, "email.erasureReminder.", map[string]string{EmailPlaceholderGraceDate: until.UTC().Format(time.DateOnly)},
		[]block{para("intro"), para("action"), italic("fine")})
}

func sendErasureText(app core.App, rec *core.Record, key string, values map[string]string, blocks []block) error {
	meta := app.Settings().Meta
	bundle := core.I18n(app)
	lang := recipientLanguage(app, rec)

	values[core.EmailPlaceholderAppName] = meta.AppName
	values[core.EmailPlaceholderAppURL] = strings.TrimRight(meta.AppURL, "/")

	escaped, plain := map[string]any{}, map[string]any{}
	for k, v := range values {
		escaped[k], plain[k] = html.EscapeString(v), v
	}

	subject, _ := core.EmailTemplate{Subject: bundle.Raw(lang, key+"subject")}.Resolve(plain)
	_, text := core.EmailTemplate{
		Body: composeBody(bundle, lang, key, blocks),
	}.Resolve(escaped)

	body, err := resolveTemplateContent(struct{ HTMLContent template.HTML }{template.HTML(text)}, //nolint:gosec // every value is escaped above
		templates.Layout, templates.HTMLBody)
	if err != nil {
		return err
	}

	return app.NewMailClient().Send(&mailer.Message{
		From:    mail.Address{Name: meta.SenderName, Address: meta.SenderAddress},
		To:      []mail.Address{{Address: rec.Email()}},
		Subject: subject,
		HTML:    body,
	})
}
