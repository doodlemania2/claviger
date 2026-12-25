package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): the domain whose lapse suspended a membership
// (sso/domain_lapse.go), so that verifying it again restores exactly those.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || col.Fields.GetByName("ssoLapsedDomain") != nil {
			return nil
		}

		col.Fields.Add(&core.TextField{Name: "ssoLapsedDomain", System: true, Hidden: true})

		return txApp.Save(col)
	}, func(txApp core.App) error {
		return dropFields(txApp, core.CollectionNameOrgMembers, "ssoLapsedDomain")
	})
}
