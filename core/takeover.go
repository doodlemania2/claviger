package core

import "ganigeorgiev.com/pocketbase/dbx"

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

// RemoveSquatterMemberships deletes the organization memberships and the live
// recovery codes of record: access to organizations the pre-registerer got
// (invited, added by a manager, or self-enrolled) for an account that is not
// theirs after all. Not called by the SSO takeover, which is about to grant its
// own membership.
func RemoveSquatterMemberships(app App, record *Record) error {
	for _, name := range []string{CollectionNameOrgMembers, CollectionNameRecoveryCodes} {
		rows, err := app.FindAllRecords(name, dbx.HashExp{"user": record.Id})
		if err != nil {
			return err
		}

		for _, row := range rows {
			if err := app.Delete(row); err != nil {
				return err
			}
		}
	}

	return nil
}
