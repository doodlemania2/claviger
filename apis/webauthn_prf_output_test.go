package apis

import (
	"slices"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestAllowPRFOutput(t *testing.T) {
	withPRF := &protocol.ParsedCredentialCreationData{}
	withPRF.ClientExtensionResults.PRF = &protocol.PRFOutputs{}

	withCredProps := &protocol.ParsedCredentialCreationData{}
	withCredProps.ClientExtensionResults.CredProps = &protocol.CredentialPropertiesOutput{}

	scenarios := []struct {
		name   string
		parsed *protocol.ParsedCredentialCreationData
		want   bool
	}{
		{"a prf output is accepted", withPRF, true},
		{"another unsolicited output is not", withCredProps, false},
		{"no output changes nothing", &protocol.ParsedCredentialCreationData{}, false},
	}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			session := &webauthn.SessionData{}
			allowPRFOutput(session, s.parsed)

			if got := slices.Contains(session.Extensions.Requested, protocol.ExtensionPRF); got != s.want {
				t.Fatalf("prf requested = %v, want %v", got, s.want)
			}
		})
	}

	allowPRFOutput(nil, withPRF)
	allowPRFOutput(&webauthn.SessionData{}, nil)
}
