package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): the state of a verified domain claim whose TXT
// record is gone (sso/domain_recheck.go). All empty while the record is there.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameSSODomains)
		if err != nil || col.Fields.GetByName("missingSince") != nil {
			return nil
		}

		col.Fields.Add(
			&core.DateField{Name: "missingSince", System: true},
			&core.NumberField{Name: "missingChecks", System: true, OnlyInt: true},
			// how many warnings reached somebody, and the last one
			&core.NumberField{Name: "warnings", System: true, OnlyInt: true},
			&core.DateField{Name: "warnedAt", System: true},
			&core.DateField{Name: "lapsedAt", System: true},
		)

		return txApp.Save(col)
	}, func(txApp core.App) error {
		return dropFields(txApp, core.CollectionNameSSODomains, "missingSince", "missingChecks", "warnings", "warnedAt", "lapsedAt")
	})
}
