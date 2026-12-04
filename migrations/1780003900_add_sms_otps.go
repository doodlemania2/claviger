package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #178): creates _smsOtps, the outstanding text-message
// sign-in codes. A row lives minutes: it is deleted when its code is used,
// after too many wrong tries, when a newer code is sent to the same number, or
// once expired. Only a hash of the code is stored. recordRef is empty for a
// code sent to a number with no account yet (sign-up by phone).
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		if _, err := txApp.FindCollectionByNameOrId(core.CollectionNameSMSOTPs); err == nil {
			return nil
		}

		col := core.NewBaseCollection(core.CollectionNameSMSOTPs)
		col.System = true
		col.Fields.Add(
			&core.TextField{Name: "collectionRef", System: true, Required: true, Max: 100},
			&core.TextField{Name: "recordRef", System: true, Max: 100},
			&core.TextField{Name: "phone", System: true, Required: true, Max: 20},
			&core.TextField{Name: "codeHash", System: true, Hidden: true, Required: true, Max: 64},
			&core.NumberField{Name: "attempts", System: true, OnlyInt: true},
			&core.DateField{Name: "expires", System: true, Required: true},
			&core.AutodateField{Name: "created", System: true, OnCreate: true},
		)
		col.AddIndex("idx_smsOtps_phone", false, "collectionRef,phone", "")
		col.AddIndex("idx_smsOtps_expires", false, "expires", "")

		if err := txApp.Save(col); err != nil {
			return err
		}

		return core.RegisterDataMapEntry(txApp, core.DataMapEntry{
			Collection: core.CollectionNameSMSOTPs, Treatment: core.DataMapTreatmentErase,
			SubjectPaths: []string{"recordRef"},
			Note:         "Outstanding text-message sign-in codes (#178). Lives minutes; holds the number and a hash of the code.",
		})
	}, func(txApp core.App) error {
		if col, err := txApp.FindCollectionByNameOrId(core.CollectionNameSMSOTPs); err == nil {
			return txApp.Delete(col)
		}

		return nil
	})
}
