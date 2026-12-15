package core_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func TestValidateWebAuthnRPID(t *testing.T) {
	t.Parallel()

	valid := []string{"", "example.com", "fedhome.app", "a.b", "sub.example.co.uk", "xn--bcher-kva.example", "a-b.example.com", "1.example.com", "a1.b2"}
	invalid := []string{
		"Example.com", "example", "localhost", "example.com.", ".example.com", "a..b", "-a.com", "a-.com",
		"a_b.com", "https://example.com", "example.com:8443", "example.com/path", "exa mple.com",
		"1.2.3.4", "::1", "[::1]",
		// accepted by the label check, refused by go-webauthn (a numeric last label)
		"1.2", "127.1", "0x7f.1", "1.2.3", "999.999.999.999", "a.123", "a.0x1f",
		strings.Repeat("a", 250) + ".com",
	}

	for _, v := range valid {
		if err := core.ValidateWebAuthnRPID(v); err != nil {
			t.Errorf("%q should be valid: %v", v, err)
		}
	}

	for _, v := range invalid {
		if err := core.ValidateWebAuthnRPID(v); err == nil {
			t.Errorf("%q should be invalid", v)
		}
	}
}
