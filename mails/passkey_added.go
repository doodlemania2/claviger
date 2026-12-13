package mails

import (
	"html"
	"html/template"
	"net/mail"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails/templates"
	"github.com/doodlemania2/claviger/tools/i18n"
	"github.com/doodlemania2/claviger/tools/mailer"
)

// Fork-local (security review of M3): the notice sent to the owner of an
// account when a passkey is added to it. A passkey is a sign-in that skips an
// enrolled TOTP and the proof every step-up gate trusts, so the owner must be
// able to notice one they did not add.

// EmailPlaceholderPasskey is the name given to the new passkey.
const EmailPlaceholderPasskey = "{PASSKEY}"

// BuiltinPasskeyAddedTemplate is the notice in the language. named adds the
// line with the passkey's name.
func BuiltinPasskeyAddedTemplate(b *i18n.Bundle, lang string, named bool) core.EmailTemplate {
	blocks := []block{para("intro")}
	if named {
		blocks = append(blocks, para("named"))
	}

	blocks = append(blocks, para("fine"), para("warning"))

	return core.EmailTemplate{
		Subject: b.Raw(lang, "email.passkeyAdded.subject"),
		Body:    composeBody(b, lang, "email.passkeyAdded.", blocks),
	}
}

// SendPasskeyAddedNotice tells the account owner that a passkey called name
// (it may be empty) was added. It is sent in the language of the account.
func SendPasskeyAddedNotice(app core.App, authRecord *core.Record, name string) error {
	if authRecord.Email() == "" {
		return nil
	}

	bundle := core.I18n(app)
	lang := recipientLanguage(app, authRecord)
	meta := app.Settings().Meta

	raw := map[string]any{
		core.EmailPlaceholderAppName: meta.AppName,
		core.EmailPlaceholderAppURL:  meta.AppURL,
		EmailPlaceholderPasskey:      name,
	}

	escaped := make(map[string]any, len(raw))
	for k, v := range raw {
		escaped[k] = html.EscapeString(v.(string))
	}

	tpl := BuiltinPasskeyAddedTemplate(bundle, lang, name != "")
	subject, _ := core.EmailTemplate{Subject: tpl.Subject}.Resolve(raw)
	_, rawBody := core.EmailTemplate{Body: tpl.Body}.Resolve(escaped)

	body, err := resolveTemplateContent(struct{ HTMLContent template.HTML }{template.HTML(rawBody)},
		templates.Layout, templates.HTMLBody)
	if err != nil {
		return err
	}

	return app.NewMailClient().Send(&mailer.Message{
		From:    mail.Address{Name: meta.SenderName, Address: meta.SenderAddress},
		To:      []mail.Address{{Address: authRecord.Email()}},
		Subject: subject,
		HTML:    body,
	})
}
