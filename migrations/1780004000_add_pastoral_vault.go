package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #86, 86-6 stage 2): the author vault for sealed
// pastoral notes. Creates the _pastoralVaultKeys system collection (a
// person's wrapped vault key, never a plaintext key), adds the vault field to
// the pastoral notes collections that exist, and registers the collection in
// the data map. The vault is off for every org until the org sets
// pastoralVault in its settings. See docs/pastoral-notes.md.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		if err := core.EnsurePastoralVaultKeys(txApp); err != nil {
			return err
		}

		if _, err := core.UpgradePastoralVault(txApp); err != nil {
			return err
		}

		return core.RegisterDataMapEntry(txApp, core.PastoralVaultKeysDataMap)
	}, func(txApp core.App) error {
		if col, err := txApp.FindCollectionByNameOrId(core.CollectionNamePastoralVaultKeys); err == nil {
			return txApp.Delete(col)
		}

		return nil
	})
}
