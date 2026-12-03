package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local: _oauthClients.refreshGraceSeconds, a per-client refresh token
// reuse grace (oidc.RefreshReuseGrace). Empty or 0 keeps the default of 10
// seconds; the bounds are 1 to 120 seconds. A client on a slow path, whose
// retry of a lost refresh response lands after 10 seconds, can widen it. It
// does nothing when the OIDC collections do not exist.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		clients, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthClients)
		if err != nil {
			return nil
		}

		if clients.Fields.GetByName("refreshGraceSeconds") != nil {
			return nil
		}

		min, max := 1.0, 120.0
		clients.Fields.Add(&core.NumberField{Name: "refreshGraceSeconds", System: true, Min: &min, Max: &max, OnlyInt: true})

		return txApp.Save(clients)
	}, nil)
}
