package apis

import (
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// parseRegistrationResponse parses a register-finish body and lets a prf output
// through (see allowPRFOutput).
func parseRegistrationResponse(body []byte, session *webauthn.SessionData) (*protocol.ParsedCredentialCreationData, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, err
	}

	allowPRFOutput(session, parsed)

	return parsed, nil
}

// allowPRFOutput lets a registration through that asked its authenticator for the
// PRF extension on its own. The vault page (#86) makes a passkey for sealing the
// vault key and requests prf at creation, which hardware keys need, but the
// register-begin options never carried it, so the library rejects the output as
// unsolicited. The output only reports whether PRF is enabled; it carries no
// secret and nothing here uses it, so that one name is accepted and every other
// unsolicited output is still refused.
func allowPRFOutput(session *webauthn.SessionData, parsed *protocol.ParsedCredentialCreationData) {
	if session == nil || parsed == nil {
		return
	}

	const prf = protocol.ExtensionPRF

	if !slices.Contains(parsed.ClientExtensionResults.Present(), prf) || slices.Contains(session.Extensions.Requested, prf) {
		return
	}

	session.Extensions.Requested = append(slices.Clone(session.Extensions.Requested), prf)
}
