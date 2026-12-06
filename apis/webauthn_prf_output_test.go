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

	withResults := &protocol.ParsedCredentialCreationData{}
	withResults.ClientExtensionResults.PRF = &protocol.PRFOutputs{Results: &protocol.PRFValues{First: []byte{1}}}

	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			session := webauthn.SessionData{}
			session.Extensions.Requested = make([]string, 0, 4)
			got, err := allowPRFOutput(session, s.parsed)
			if err != nil {
				t.Fatal(err)
			}

			if has := slices.Contains(got.Extensions.Requested, protocol.ExtensionPRF); has != s.want {
				t.Fatalf("prf requested = %v, want %v", has, s.want)
			}

			// the caller's session (and its backing array) is never written
			if len(session.Extensions.Requested) != 0 || session.Extensions.Requested[:1][0] != "" {
				t.Fatalf("input session was mutated: %v", session.Extensions.Requested[:1])
			}
		})
	}

	if _, err := allowPRFOutput(webauthn.SessionData{}, withResults); err == nil {
		t.Fatal("prf results must be refused")
	}

	if _, err := allowPRFOutput(webauthn.SessionData{}, nil); err != nil {
		t.Fatal(err)
	}
}
