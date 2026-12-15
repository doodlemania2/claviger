package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (TDP-1076): _webauthnCredentials.rpId is the WebAuthn RP ID a
// passkey was registered under. A credential is only usable under a collection
// whose effective RP ID equals it. An empty value means "the instance default
// RP ID" (every credential that exists today), so nothing is backfilled and
// existing rows are untouched.
//
// The field is hidden like the other authenticator-derived fields: the generic
// records API never serializes it; the owner-facing list endpoint reads it.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
		if err != nil || col.Fields.GetByName("rpId") != nil {
			return nil
		}

		col.Fields.Add(&core.TextField{Name: "rpId", System: true, Hidden: true})

		return txApp.Save(col)
	}, func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameWebAuthnCredentials)
		if err != nil || col.Fields.GetByName("rpId") == nil {
			return nil
		}

		col.Fields.RemoveByName("rpId")

		// the validator refuses to drop a system field, and this one is ours
		return txApp.SaveNoValidate(col)
	})
}
