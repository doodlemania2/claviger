package mails

import (
	"errors"
	"strings"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// EmailPlaceholderRemoved is the list of sign-in methods that were removed.
const EmailPlaceholderRemoved = "{REMOVED}"

// SSOLapseReturnNotice tells a person who came back after their organization's
// domain had lapsed which sign-in methods were removed, and why.
type SSOLapseReturnNotice struct {
	Org     *core.Record
	User    *core.Record
	Domain  string
	Since   time.Time // zero: unknown
	Removed core.CredentialsRemoved
}

// SendSSOLapseReturnNotice sends the mail in the language of the account.
func SendSSOLapseReturnNotice(app core.App, n *SSOLapseReturnNotice) error {
	const key = "email.ssoLapseReturn."

	bundle, lang := core.I18n(app), recipientLanguage(app, n.User)
	removed := []string{bundle.Raw(lang, key+"password")}

	for _, item := range []struct {
		count int
		name  string
	}{
		{n.Removed.Passkeys, "passkeys"},
		{n.Removed.Links, "links"},
		{n.Removed.TOTP, "totp"},
		{n.Removed.RecoveryCodes, "recoveryCodes"},
	} {
		if item.count > 0 {
			removed = append(removed, bundle.Raw(lang, key+item.name))
		}
	}

	switch n.Removed.Phone {
	case core.PhoneResetRemoved:
		removed = append(removed, bundle.Raw(lang, key+"phone"))
	case core.PhoneResetUnconfirmed:
		removed = append(removed, bundle.Raw(lang, key+"phoneUnconfirmed"))
	case core.PhoneResetNone:
	}

	since := "?"
	if !n.Since.IsZero() {
		since = n.Since.UTC().Format(time.DateOnly)
	}

	sent, err := sendOrgNotice(app, "ssoLapseReturn", n.Org, map[string]string{
		EmailPlaceholderDomain: n.Domain, EmailPlaceholderDate: since, EmailPlaceholderRemoved: strings.Join(removed, "; "),
	}, []*core.Record{n.User})
	if err == nil && sent == 0 {
		err = errors.New("the account has no email address")
	}

	return err
}
