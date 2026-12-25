package sso

import (
	"context"
	"errors"
	"net/http"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
)

// New private keys are made only on a server with a settings encryption key, so
// they start out sealed. A connection that has unsealed keys all the same (made
// by an earlier build) keeps working: turning it off would lock its people out.
// While the server has no key, activate, reactivate and retire write those
// existing keys back unsealed. The administrator gets a notice, and the
// keys are sealed by the daily job once the server has a key.

const unsealedKeysMessage = "This server has no settings encryption key, so the private keys of the connection could only be stored " +
	"unencrypted. Ask its operator to set one (PB_ENCRYPTION_KEY) first."

// checkNewKeysSealed refuses to make keys that could not be sealed.
func checkNewKeysSealed(app core.App) error {
	if core.CanSealSSOSecrets(app) {
		return nil
	}

	return newErr(http.StatusConflict, "saml_keys_unsealed", unsealedKeysMessage)
}

// checkSAMLSealing refuses to turn on an option that needs private keys while
// they cannot be sealed. An option that is on already may stay on.
func checkSAMLSealing(app core.App, rec *core.Record, c *Connection) error {
	if c.Type != typeSAML || core.CanSealSSOSecrets(app) {
		return nil
	}

	var was samlSettings

	if !rec.IsNew() {
		if stored, err := app.FindRecordById(core.CollectionNameSSOConnections, rec.Id); err == nil {
			if old, err := LoadConnection(app, stored); err == nil {
				was = samlConfig(old)
			}
		}
	}

	s := samlConfig(c)
	if (s.SignRequests && !was.SignRequests) || (s.EncryptedAssertions && !was.EncryptedAssertions) {
		return newErr(http.StatusBadRequest, "saml_keys_unsealed", unsealedKeysMessage)
	}

	return nil
}

// SealSAMLKeys seals keys that were stored before the server had a key.
func SealSAMLKeys(app core.App, ctx context.Context) error {
	if !core.CanSealSSOSecrets(app) {
		return nil
	}

	rows, err := app.FindRecordsByFilter(core.CollectionNameSSOConnections, "samlKeys!=''", "", 0, 0)
	if err != nil {
		return err
	}

	var errs []error

	for _, r := range rows {
		plain := r.GetString("samlKeys")
		if core.IsSealedSSOSecret(plain) {
			continue
		}

		sealed, err := core.SetSSOSecret(app, plain)
		if err != nil {
			errs = append(errs, err)

			continue
		}

		// only the value that was read: a rotation may have replaced it
		_, err = app.WithContext(ctx).NonconcurrentDB().Update(core.CollectionNameSSOConnections,
			dbx.Params{"samlKeys": sealed}, dbx.HashExp{"id": r.Id, "samlKeys": plain}).Execute()
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func unsealedNotice(rec *core.Record) []Notice {
	if v := rec.GetString("samlKeys"); v == "" || core.IsSealedSSOSecret(v) {
		return nil
	}

	return []Notice{{"saml_keys_unsealed",
		"The private keys of this connection are stored unencrypted, also in backups. Ask the operator of this server to set a settings " +
			"encryption key (PB_ENCRYPTION_KEY); the keys are then encrypted within a day. Rotate them afterwards."}}
}
