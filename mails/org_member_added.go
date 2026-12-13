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

// Security review 4: the notice sent to a person an owner or admin added to an
// org by hand. It names the org and who added them and says what to do if that
// was unexpected. It carries no link and grants nothing.

const EmailPlaceholderAddedBy = "{ADDED_BY}"

func init() {
	core.OrgMemberAddedNotifier = SendOrgMemberAddedNotice
}

// BuiltinOrgMemberAddedTemplate is the notice in the language.
func BuiltinOrgMemberAddedTemplate(b *i18n.Bundle, lang string) core.EmailTemplate {
	return core.EmailTemplate{
		Subject: b.Raw(lang, "email.orgMemberAdded.subject"),
		Body:    composeBody(b, lang, "email.orgMemberAdded.", []block{para("intro"), para("unexpected"), italic("fine")}),
	}
}

// SendOrgMemberAddedNotice emails the person. It does nothing, and returns nil,
// when the account has no email address.
func SendOrgMemberAddedNotice(app core.App, n *core.OrgMemberAddedNotice) error {
	to := n.Person.Email()
	if to == "" {
		return nil
	}

	bundle := core.I18n(app)
	lang := recipientLanguage(app, n.Person)
	meta := app.Settings().Meta

	addedBy := n.AddedBy
	if addedBy == "" {
		addedBy = bundle.Raw(lang, "email.invitation.someone")
	}

	raw := map[string]any{
		core.EmailPlaceholderAppName: meta.AppName,
		EmailPlaceholderOrgName:      n.Org.GetString("name"),
		EmailPlaceholderAddedBy:      addedBy,
	}

	escaped := make(map[string]any, len(raw))
	for k, v := range raw {
		escaped[k] = html.EscapeString(v.(string))
	}

	tpl := BuiltinOrgMemberAddedTemplate(bundle, lang)
	subject, _ := core.EmailTemplate{Subject: tpl.Subject}.Resolve(raw)
	_, rawBody := core.EmailTemplate{Body: tpl.Body}.Resolve(escaped)

	body, err := resolveTemplateContent(struct{ HTMLContent template.HTML }{template.HTML(rawBody)},
		templates.Layout, templates.HTMLBody)
	if err != nil {
		return err
	}

	return app.NewMailClient().Send(&mailer.Message{
		From:    mail.Address{Name: meta.SenderName, Address: meta.SenderAddress},
		To:      []mail.Address{{Address: to}},
		Subject: subject,
		HTML:    body,
	})
}
