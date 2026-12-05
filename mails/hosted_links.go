package mails

import (
	"strings"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local: where the confirm links of the auth emails point.
//
// Upstream links every confirm email (verification, password reset, email
// change) to the admin UI: {APP_URL}/_/#/auth/confirm-.../{TOKEN}. An edge
// gateway that guards /_ (as many deployments do, since it is the dashboard)
// then shows its own login to everyone who clicks the link, and the fragment
// never reaches the edge, so it cannot tell those routes from the dashboard.
//
// For the records of app collections the links open the public hosted pages
// (apis/account_pages.go) instead: {APP_URL}/auth/confirm-.../{TOKEN}. That
// also covers a collection whose stored template is a copy of the old default.
// Superusers keep the admin UI.

// the kinds with a hosted page; passkey reset still runs in the admin UI
var hostedConfirmKinds = []string{"confirm-verification/", "confirm-password-reset/", "confirm-email-change/"}

func hostedConfirmLinks(record *core.Record, t core.EmailTemplate) core.EmailTemplate {
	if record == nil || record.Collection().Name == core.CollectionNameSuperusers {
		return t
	}

	for _, kind := range hostedConfirmKinds {
		t.Body = strings.ReplaceAll(t.Body, core.EmailPlaceholderAppURL+"/_/#/auth/"+kind, core.EmailPlaceholderAppURL+"/auth/"+kind)
	}

	return t
}
