package core

import (
	"net"
	"strings"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
)

// ValidateWebAuthnRPID checks a collection's WebAuthn RP ID. Empty is valid
// (the instance default). Otherwise it must be a lowercase DNS hostname made of
// at least two labels (a-z, 0-9, hyphen; no scheme, port, path, IP address,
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

	return nil
}

func validRPIDLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}

	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}
