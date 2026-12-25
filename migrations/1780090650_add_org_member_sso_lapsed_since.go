package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): when the TXT record of a claim was last seen
// before it went missing, and the same time on the memberships that the lapse
// suspended: sign-in methods added since go when the person returns
// (sso/domain_return.go). Empty means unknown, and then all of them go.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		for _, f := range [][2]string{
			{core.CollectionNameSSODomains, "lastFoundAt"},
			{core.CollectionNameOrgMembers, "ssoLapsedSince"},
		} {
			col, err := txApp.FindCollectionByNameOrId(f[0])
			if err != nil || col.Fields.GetByName(f[1]) != nil {
				continue
			}

			col.Fields.Add(&core.DateField{Name: f[1], System: true, Hidden: true})

			if err := txApp.Save(col); err != nil {
				return err
			}
		}

		return nil
	}, func(txApp core.App) error {
		if err := dropFields(txApp, core.CollectionNameOrgMembers, "ssoLapsedSince"); err != nil {
			return err
		}

		return dropFields(txApp, core.CollectionNameSSODomains, "lastFoundAt")
	})
}
