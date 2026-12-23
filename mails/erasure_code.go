package mails

import (
	"html"
	"html/template"
	"net/mail"
	"strings"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails/templates"
	"github.com/doodlemania2/claviger/tools/mailer"
)

// Fork-local: the code that proves an account deletion on the hosted page
// /account/delete. It is not a sign-in code, and the email says so.

const emailPlaceholderCode = "{CODE}"

func init() {
	core.ErasureCodeNotifier = SendErasureCode
}

// SendErasureCode emails the code in the language of the person.
func SendErasureCode(app core.App, rec *core.Record, code string) error {
	const key = "email.erasureCode."

	meta := app.Settings().Meta
	bundle := core.I18n(app)
	lang := recipientLanguage(app, rec)

	values := map[string]string{
		core.EmailPlaceholderAppName: meta.AppName,
		core.EmailPlaceholderAppURL:  strings.TrimRight(meta.AppURL, "/"),
		emailPlaceholderCode:         code,
	}

	escaped, plain := map[string]any{}, map[string]any{}
	for k, v := range values {
		escaped[k], plain[k] = html.EscapeString(v), v
	}

	subject, _ := core.EmailTemplate{Subject: bundle.Raw(lang, key+"subject")}.Resolve(plain)
	_, text := core.EmailTemplate{
		Body: composeBody(bundle, lang, key, []block{para("intro"), para("code"), italic("fine")}),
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
