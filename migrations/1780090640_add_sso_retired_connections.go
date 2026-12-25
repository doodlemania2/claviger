package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): the deleted single sign-on connections of an
// organization (core/sso_retired.go), filled in for the ones deleted before,
// and the role a member lost because their groups were withheld (sso/withheld.go).
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		orgs, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgs)
		if err != nil || orgs.Fields.GetByName("ssoRetiredConnections") != nil {
			return nil
		}

		orgs.Fields.Add(&core.JSONField{Name: "ssoRetiredConnections", System: true, Hidden: true, MaxSize: 1 << 20})

		if err := txApp.Save(orgs); err != nil {
			return err
		}

		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil {
			return err
		}

		members.Fields.Add(&core.TextField{Name: "ssoDroppedRole", System: true, Hidden: true})

		if err := txApp.Save(members); err != nil {
			return err
		}

		return core.BackfillRetiredSSOConnections(txApp)
	}, func(txApp core.App) error {
		if err := dropFields(txApp, core.CollectionNameOrgMembers, "ssoDroppedRole"); err != nil {
			return err
		}

		return dropFields(txApp, core.CollectionNameOrgs, "ssoRetiredConnections")
	})
}
