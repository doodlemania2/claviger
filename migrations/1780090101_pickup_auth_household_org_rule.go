package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit M1): the write rules of pickup_authorizations let
// an owner or admin of the row's own org field add a person to a child's pickup
// list, and the records API evaluates that rule on the client-submitted org.
// Installs copy the rule into the collection, so this rewrites the stored text
// to judge the admin against the household's org ("household.org"). A rule
// somebody edited is left alone. No down step: the old text is the weaker one.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		_, err := core.UpgradePickupAuthRules(txApp)

		return err
	}, func(txApp core.App) error {
		return nil
	})
}
