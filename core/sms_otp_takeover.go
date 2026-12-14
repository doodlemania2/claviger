package core

// Fork-local (TDP-1047 U6): the credentials a pre-creator may have attached to
// an account whose number a text-message code proves for the first time.

// RemoveCredentialsForSMSTakeover deletes the linked OAuth2 identities, the
// passkeys, the API keys and the TOTP enrollment of record. Call it on a
// transaction app, in the same transaction as the save of the record itself.
func RemoveCredentialsForSMSTakeover(txApp App, record *Record) error {
	if err := txApp.DeleteAllExternalAuthsByRecord(record); err != nil {
		return err
	}

	if err := DeleteWebAuthnCredentialsByRecord(txApp, record); err != nil {
		return err
	}

	if err := DeleteAPIKeysByRecord(txApp, record); err != nil {
		return err
	}

	return DeleteTOTPByRecord(txApp, record)
}
