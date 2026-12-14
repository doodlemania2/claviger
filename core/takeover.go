package core

// Fork-local (TDP-1047): what an account that someone else pre-registered may
// carry when its address or number is proved by the real owner. The takeover
// paths (email OTP, password reset, OAuth2, SSO, text message) call these in
// the transaction that saves the account.

// RemoveSquatterCredentials deletes the passkeys, API keys and TOTP enrollment
// of record: second factors and machine credentials the pre-registerer made.
func RemoveSquatterCredentials(app App, record *Record) error {
	if err := DeleteWebAuthnCredentialsByRecord(app, record); err != nil {
		return err
	}

	if err := DeleteAPIKeysByRecord(app, record); err != nil {
		return err
	}

	return DeleteTOTPByRecord(app, record)
}
