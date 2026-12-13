package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit 2026-12-13, M5): the owner rule of _consents and
// _consentEvents compared the untyped subject id to the auth id, so an account
// registered with the id of a household member read that member's consent
// rows. The rule now also requires subjectType = "user". Installs that already
// ran 1780002200 hold the old rule (the rules of a system collection cannot be
// changed by a validated save), so it is rewritten here without validation.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		_, err := core.UpgradeConsentOwnRules(txApp)

		return err
	}, nil)
}
