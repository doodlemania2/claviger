package core

import (
	"context"
	"net/http"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/router"
)

// Fork-local (TDP-1047): what an account that someone else pre-registered may
// carry when its address or number is proved by the real owner. The takeover
// paths (email OTP, password reset, OAuth2, SSO, text message) call these in
// the transaction that saves the account.

// RemoveSquatterCredentials deletes the passkeys, API keys and TOTP enrollment
// of record: second factors and machine credentials the pre-registerer made.
func RemoveSquatterCredentials(app App, record *Record) error {
	// take the account row first: a credential insert that authenticated with
	// the old token key either committed before this (and is deleted below) or
	// waits and then sees the new key (RequireUnchangedOwner)
	if err := lockRecordRow(app, record); err != nil {
		return err
	}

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
// theirs after all.
func RemoveSquatterMemberships(app App, record *Record) error {
	return RemoveSquatterMembershipsExcept(app, record, "")
}

// RemoveSquatterMembershipsExcept is RemoveSquatterMemberships that keeps the
// membership of one org: the SSO takeover keeps the one of the connection's own
// org, which vouches for the person (it may have been provisioned for them).
func RemoveSquatterMembershipsExcept(app App, record *Record, keepOrg string) error {
	for _, name := range []string{CollectionNameOrgMembers, CollectionNameRecoveryCodes} {
		rows, err := app.FindAllRecords(name, dbx.HashExp{"user": record.Id})
		if err != nil {
			return err
		}

		for _, row := range rows {
			if keepOrg != "" && name == CollectionNameOrgMembers && row.GetString("org") == keepOrg {
				continue
			}

			// the last owner goes too, with a warning (noteLastOwnerRemoved)
			if name == CollectionNameOrgMembers {
				if err := noteLastOwnerRemoved(app, row); err != nil {
					return err
				}
			}

			if err := app.WithContext(withOrgDeletion(app.Context())).Delete(row); err != nil {
				return err
			}
		}
	}

	return nil
}

// AuditActionOrgOwnerLost is the audit action of a takeover that leaves an
// organization without an owner. The target is the organization.
const AuditActionOrgOwnerLost = "org_owner_lost"

// noteLastOwnerRemoved logs and audits that a takeover removes the last owner of an org.
// Refusing instead would fail the owner's proof for good, and an owner
// membership left behind lets the staff of that org recover the account.
func noteLastOwnerRemoved(app App, member *Record) error {
	org := member.GetString("org")
	if !isActiveOrgOwner(member) || countOtherActiveOwners(app, org, member.Id) != 0 {
		return nil
	}

	app.Logger().Warn("An organization lost its last owner: that account was pre-registered and its real owner took it over. "+
		"A superuser must name a new owner.", "orgId", org, "recordId", member.GetString("user"))

	if !auditAvailable(app) {
		return nil
	}

	entry := &AuditEntry{
		Action:         AuditActionOrgOwnerLost,
		CollectionName: CollectionNameOrgs,
		RecordId:       org,
		Meta:           map[string]any{"orgId": org, "user": member.GetString("user")},
	}
	if c, err := app.FindCachedCollectionByNameOrId(CollectionNameOrgs); err == nil {
		entry.CollectionId = c.Id
	}
	applyAuditContext(app.Context(), entry)

	return WriteAuditEntry(app, app.Context(), entry, nil)
}

// lockRecordRow takes the row lock of record with a write that changes nothing.
// SELECT ... FOR UPDATE is not available on every engine; a write is.
func lockRecordRow(app App, record *Record) error {
	_, err := app.DB().NewQuery("UPDATE {{" + record.Collection().Name + "}} SET [[" + FieldNameTokenKey +
		"]] = [[" + FieldNameTokenKey + "]] WHERE [[id]] = {:id}").Bind(dbx.Params{"id": record.Id}).Execute()

	return err
}

// RequireUnchangedOwner locks the row of owner (the account a request
// authenticated as) and fails with a 409 when its token key is no longer the
// one the request carried. Every takeover refreshes the token key, so a
// changed key means the account was taken over while the request ran. Call it
// on a transaction app, in the transaction that writes the credential.
func RequireUnchangedOwner(app App, owner *Record) error {
	if err := lockRecordRow(app, owner); err != nil {
		return err
	}

	var stored string
	err := app.DB().NewQuery("SELECT [[" + FieldNameTokenKey + "]] FROM {{" + owner.Collection().Name + "}} WHERE [[id]] = {:id}").
		Bind(dbx.Params{"id": owner.Id}).Row(&stored)
	if err != nil {
		return err
	}

	if stored != owner.TokenKey() {
		return router.NewApiError(http.StatusConflict,
			"The account changed while the request ran. Sign in again and retry.", nil)
	}

	return nil
}

// SaveForOwner saves a credential record (API key, passkey, TOTP) for owner in
// a transaction that first runs RequireUnchangedOwner.
func SaveForOwner(app App, ctx context.Context, owner, credential *Record) error {
	return app.RunInTransaction(func(txApp App) error {
		if err := RequireUnchangedOwner(txApp, owner); err != nil {
			return err
		}

		return txApp.WithContext(ctx).Save(credential)
	})
}
