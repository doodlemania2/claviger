package apis

import (
	"encoding/base64"
	"errors"

	"github.com/doodlemania2/claviger/core"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// errPasskeyAssertion is the one answer for every reason an assertion fails.
var errPasskeyAssertion = errors.New("failed to verify the passkey")

// beginOwnPasskeyAssertion starts a ceremony in which record proves one of its
// own passkeys, for one purpose. It returns the browser options and the token
// of the single-use session.
func beginOwnPasskeyAssertion(app core.App, record *core.Record, purpose string) (*protocol.CredentialAssertion, string, error) {
	collection := record.Collection()

	wa, err := initWebAuthnFor(app, collection)
	if err != nil {
		return nil, "", err
	}

	creds, _, err := loadUserCredentialsFor(app, collection, record)
	if err != nil {
		return nil, "", err
	}

	if len(creds) == 0 {
		return nil, "", errPasskeyAssertion
	}

	options, session, err := beginWebAuthnLogin(wa, &webauthnUserAdapter{record: record, credentials: creds})
	if err != nil {
		return nil, "", err
	}

	return options, storeWebAuthnSessionFor(app, session, record.Id, false, purpose), nil
}

// finishOwnPasskeyAssertion verifies the browser's answer with the checks of a
// sign-in: single-use session, purpose, owner, signature, origin and clone
// detection. It returns the id of the passkey and issues no token.
func finishOwnPasskeyAssertion(app core.App, record *core.Record, purpose, sessionToken string, body []byte) (string, error) {
	entry, err := retrieveWebAuthnSession(app, sessionToken)
	if err != nil {
		return "", errPasskeyAssertion
	}
	defer deleteWebAuthnSession(app, sessionToken)

	if entry.Decoy || entry.Purpose != purpose || !constantTimeIdentityCompare(entry.RecordId, record.Id) {
		return "", errPasskeyAssertion
	}

	return checkOwnPasskeyAssertion(app, record, entry.Session, body)
}

// checkOwnPasskeyAssertion validates the answer of the authenticator.
func checkOwnPasskeyAssertion(app core.App, record *core.Record, session *webauthn.SessionData, body []byte) (string, error) {
	collection := record.Collection()

	wa, err := initWebAuthnFor(app, collection)
	if err != nil {
		return "", err
	}

	creds, _, err := loadUserCredentialsFor(app, collection, record)
	if err != nil {
		return "", err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return "", errPasskeyAssertion
	}

	cred, err := wa.ValidateLogin(&webauthnUserAdapter{record: record, credentials: creds}, *session, parsed)
	if err != nil || cred == nil {
		return "", errPasskeyAssertion
	}

	if cred.Authenticator.CloneWarning {
		app.Logger().Warn("webauthn_clone_warning", "recordId", record.Id, "collectionId", collection.Id,
			"reportedSignCount", cred.Authenticator.SignCount, "context", "erasure")

		return "", errPasskeyAssertion
	}

	recordWebAuthnCredentialUse(app, collection, record, cred)

	return base64.RawURLEncoding.EncodeToString(cred.ID), nil
}
