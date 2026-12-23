package mails

import (
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): the TXT record of a verified single sign-on domain
// is gone (a warning), or stayed away for the whole grace period (the claim
// lapsed).

const (
	EmailPlaceholderDomain   = "{DOMAIN}"
	EmailPlaceholderTXTValue = "{TXT_VALUE}"
	EmailPlaceholderDate     = "{DATE}"
)

// SSODomainNotice is the content of both mails.
type SSODomainNotice struct {
	Org        *core.Record
	Recipients []*core.Record
	Lapsed     bool
	Domain     string
	TXTValue   string
	LapsesAt   time.Time // zero: claims never lapse on this server
}

// SendSSODomainNotice returns how many recipients the mail was sent to.
func SendSSODomainNotice(app core.App, n *SSODomainNotice) (int, error) {
	prefix := "ssoDomainMissing"
	date := ""

	switch {
	case n.Lapsed:
		prefix = "ssoDomainLapsed"
	case n.LapsesAt.IsZero():
		prefix = "ssoDomainMissingNoLapse"
	default:
		date = n.LapsesAt.UTC().Format(time.DateOnly)
	}

	return sendOrgNotice(app, prefix, n.Org, map[string]string{
		EmailPlaceholderDomain: n.Domain, EmailPlaceholderTXTValue: n.TXTValue, EmailPlaceholderDate: date,
	}, n.Recipients)
}
