package apis

import (
	"strings"

	"github.com/doodlemania2/claviger/core"
)

// limitOAuth2SignUp leaves the submitted password out of a new account whose
// address is not the one the provider reported. The create endpoint then sets a
// random password, as it does when none is sent; the person sets their own with
// a password reset.
func limitOAuth2SignUp(payload map[string]any, providerEmail string) {
	email, _ := payload[core.FieldNameEmail].(string)

	// (both are empty when neither side has an address)
	if strings.EqualFold(email, providerEmail) {
		return
	}

	delete(payload, core.FieldNamePassword)
	delete(payload, core.FieldNamePassword+"Confirm")
}
