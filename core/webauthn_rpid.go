package core

import (
	"net"
	"regexp"
	"strings"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"github.com/go-webauthn/webauthn/protocol"
)

// ValidateWebAuthnRPID checks a collection's WebAuthn RP ID. Empty is valid
// (the instance default). Otherwise it must be a lowercase DNS hostname made of
// at least two labels, the last not numeric (a-z, 0-9, hyphen; no scheme, port, path, IP address,
// underscore or trailing dot), 253 characters at most.
//
// Uppercase is rejected rather than normalised: the RP ID is hashed into every
// credential, so what is stored must be exactly what the browser will use.
func ValidateWebAuthnRPID(rpID string) error {
	if rpID == "" {
		return nil
	}

	invalid := func(msg string) error {
		return validation.NewError("validation_invalid_rp_id", msg)
	}

	if len(rpID) > 253 {
		return invalid("The RP ID must be at most 253 characters.")
	}
	if rpID != strings.ToLower(rpID) {
		return invalid("The RP ID must be lowercase.")
	}
	if net.ParseIP(rpID) != nil || net.ParseIP(strings.Trim(rpID, "[]")) != nil {
		return invalid("The RP ID must be a domain name, not an IP address.")
	}

	labels := strings.Split(rpID, ".")
	if len(labels) < 2 {
		return invalid("The RP ID must be a domain with at least two labels, such as example.com.")
	}

	for _, label := range labels {
		if !validRPIDLabel(label) {
			return invalid("The RP ID must be a bare hostname: lowercase letters, digits and hyphens in labels separated by single dots (no scheme, port, path, underscore or trailing dot).")
		}
	}

	// the library the ceremonies run on refuses more than the checks above (a
	// numeric last label such as 1.2 or 127.1, which a browser reads as an
	// IPv4 address); an ID it refuses would break every sign-in
	if err := protocol.ValidateRPID(rpID); err != nil {
		return invalid("The RP ID must be a domain name the passkey library accepts: its last label cannot be a number.")
	}

	return nil
}

var rpIDLabelRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validRPIDLabel(label string) bool {
	return rpIDLabelRegex.MatchString(label)
}
