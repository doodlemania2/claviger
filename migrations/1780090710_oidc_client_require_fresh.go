package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local: _oauthClients.requireFreshSignIn, "always require a new sign-in".
// Off for every client that exists. It does nothing when the OIDC collections
// do not exist.
func init() {
	const field = "requireFreshSignIn"

	core.SystemMigrations.Register(func(txApp core.App) error {
		clients, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthClients)
		if err != nil || clients.Fields.GetByName(field) != nil {
			return nil
		}

		clients.Fields.Add(&core.BoolField{Name: field, System: true})

		return txApp.Save(clients)
	}, func(txApp core.App) error {
		clients, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthClients)
		if err != nil || clients.Fields.GetByName(field) == nil {
			return nil
		}

		clients.Fields.RemoveByName(field)

		return txApp.SaveNoValidate(clients)
	})
}
