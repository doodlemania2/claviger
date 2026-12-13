package migrations

import (
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local (security audit 2026-12-13, M5): the owner rule of _consents and
// _consentEvents compared the untyped subject id to the auth id, so an account
// registered with the id of a household member read that member's consent
// rows. The rule now also requires subjectType = "user". Installs that already
// ran 1780002200 hold the old rule (the rules of a system collection cannot be
// edited from the UI), so it is rewritten here.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		for _, name := range []string{core.CollectionNameConsents, core.CollectionNameConsentEvents} {
			col, err := txApp.FindCollectionByNameOrId(name)
			if err != nil {
				continue // no organizations model, nothing to fix
			}

			col.ListRule = types.Pointer(core.ConsentOwnRule)
			col.ViewRule = types.Pointer(core.ConsentOwnRule)

			if err := txApp.Save(col); err != nil {
				return err
			}
		}

		return nil
	}, nil)
}
