package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (TDP-1047 U6): creates _smsOtpProofs, one row per account whose
// number a text-message code has proved at least once. The first proof of an
// account with no row takes the account back from whoever pre-created it; an
// account with a row (a verified owner who changed their number) is not wiped.
// Server-written only: no rules, so only superusers and the server see it.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		if _, err := txApp.FindCollectionByNameOrId(core.CollectionNameSMSOTPProofs); err == nil {
			return nil
		}

		col := core.NewBaseCollection(core.CollectionNameSMSOTPProofs)
		col.System = true
		col.Fields.Add(
			&core.TextField{Name: "collectionRef", System: true, Required: true, Max: 100},
			&core.TextField{Name: "recordRef", System: true, Required: true, Max: 100},
			&core.AutodateField{Name: "created", System: true, OnCreate: true},
		)
		col.AddIndex("idx_smsOtpProofs_record", true, "collectionRef,recordRef", "")

		if err := txApp.Save(col); err != nil {
			return err
		}

		return core.RegisterDataMapEntry(txApp, core.DataMapEntry{
			Collection: core.CollectionNameSMSOTPProofs, Treatment: core.DataMapTreatmentErase,
			SubjectPaths: []string{"recordRef"},
			Note:         "Marks an account whose phone number a text-message code proved once (TDP-1047). No number, no code.",
		})
	}, func(txApp core.App) error {
		if col, err := txApp.FindCollectionByNameOrId(core.CollectionNameSMSOTPProofs); err == nil {
			return txApp.Delete(col)
		}

		return nil
	})
}
