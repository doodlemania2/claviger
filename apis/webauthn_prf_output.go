package apis

import (
	"errors"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// errPRFResults is returned for a registration that carries PRF results.
var errPRFResults = errors.New("registration carries prf results")

// parseRegistrationResponse parses a register-finish body and lets a prf
// "enabled" output through (see allowPRFOutput). It never writes to session: the
// stored session is shared by concurrent requests, so the (possibly adjusted)
// copy is returned for the caller to verify against.
func parseRegistrationResponse(body []byte, session webauthn.SessionData) (*protocol.ParsedCredentialCreationData, webauthn.SessionData, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, session, err
	}

	session, err = allowPRFOutput(session, parsed)
	if err != nil {
		return nil, session, err
	}

	return parsed, session, nil
}

// allowPRFOutput lets a registration through that asked its authenticator for the
// PRF extension on its own. The vault page (#86) makes a passkey for sealing the
// vault key and requests prf at creation, which hardware keys need, but the
// register-begin options never carried it, so the library rejects the output as
// unsolicited. Only prf.enabled is accepted: a prf output with results (first or
// second) is key material, which the server must never receive, so it is refused
// with an error. Every other unsolicited output is still refused by the library.
// The session is taken and returned by value, with Requested cloned, so the
// caller's stored session is never mutated.
func allowPRFOutput(session webauthn.SessionData, parsed *protocol.ParsedCredentialCreationData) (webauthn.SessionData, error) {
	if parsed == nil {
		return session, nil
	}

	const prf = protocol.ExtensionPRF

	if !slices.Contains(parsed.ClientExtensionResults.Present(), prf) {
		return session, nil
	}

	if out := parsed.ClientExtensionResults.PRF; out != nil && out.Results != nil {
		return session, errPRFResults
	}

	if !slices.Contains(session.Extensions.Requested, prf) {
		session.Extensions.Requested = append(slices.Clone(session.Extensions.Requested), prf)
	}

	return session, nil
}
