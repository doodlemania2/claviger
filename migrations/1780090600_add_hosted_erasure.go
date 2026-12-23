package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local: deleting an account from an app (docs/specs/erasure-provider-proof.md).
//
//   - _dataRequests.statusHash: the hash of the token an app's server asks for
//     the result with.
//   - _dataRequests.providerTokens: the sealed tokens to revoke at the sign-in
//     provider when the job runs. Empty as soon as they are used or dropped.
//   - _oauthClients.accountDeletionUris: where /account/delete may return to.
//     Empty (the default) means the client cannot start a deletion.
//
// Both _dataRequests fields are hidden, also from superusers.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		if dr, err := txApp.FindCollectionByNameOrId(core.CollectionNameDataRequests); err == nil && dr.Fields.GetByName("statusHash") == nil {
			dr.Fields.Add(
				&core.TextField{Name: "statusHash", System: true, Hidden: true, Max: 64},
				&core.TextField{Name: "providerTokens", System: true, Hidden: true, Max: 20000},
			)
			dr.AddIndex("idx_dataRequests_statusHash", false, "statusHash", "")

			if err := txApp.Save(dr); err != nil {
				return err
			}
		}

		if clients, err := txApp.FindCollectionByNameOrId(core.CollectionNameOAuthClients); err == nil &&
			clients.Fields.GetByName("accountDeletionUris") == nil {
			clients.Fields.Add(&core.JSONField{Name: "accountDeletionUris", System: true, MaxSize: 1 << 16})

			return txApp.Save(clients)
		}

		return nil
	}, nil)
}
