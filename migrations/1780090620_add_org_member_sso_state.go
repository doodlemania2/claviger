package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): when the identity provider last listed a member's
// groups, and the connection that has withheld them since (sso/withheld.go).
// Empty for the rows that exist: their clock starts at the next sign-in
// without groups.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || col.Fields.GetByName("ssoGroupsAt") != nil {
			return nil
		}

		col.Fields.Add(
			&core.DateField{Name: "ssoGroupsAt", System: true, Hidden: true},
			&core.TextField{Name: "ssoGroupsWithheld", System: true, Hidden: true},
		)

		return txApp.Save(col)
	}, func(txApp core.App) error {
		return dropFields(txApp, core.CollectionNameOrgMembers, "ssoGroupsAt", "ssoGroupsWithheld")
	})
}
