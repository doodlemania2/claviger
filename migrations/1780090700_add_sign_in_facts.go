package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local: how a session was signed in, for the ID tokens issued from it.
//
//   - _sessions.factors: the methods of a multi-factor sign-in, in order.
//   - _sessions.providerAuthTime: when the person signed in at the provider
//     ("Continue with ..."), as the provider says. Empty: it does not say.
//   - _mfas.providerAuthTime and _mfas.freshFor carry what a provider said
//     as first factor over to the second one.
//
// Existing rows keep empty values, which mean "not known".
var signInFactFields = map[string][]func() core.Field{
	core.CollectionNameSessions: {
		func() core.Field { return &core.TextField{Name: "factors", System: true, Hidden: true, Max: 100} },
		func() core.Field { return &core.DateField{Name: "providerAuthTime", System: true, Hidden: true} },
	},
	core.CollectionNameMFAs: {
		func() core.Field { return &core.DateField{Name: "providerAuthTime", System: true, Hidden: true} },
		func() core.Field { return &core.TextField{Name: "freshFor", System: true, Hidden: true, Max: 100} },
	},
}

func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		return eachSignInFactField(txApp, func(col *core.Collection, f core.Field) {
			if col.Fields.GetByName(f.GetName()) == nil {
				col.Fields.Add(f)
			}
		})
	}, func(txApp core.App) error {
		return eachSignInFactField(txApp, func(col *core.Collection, f core.Field) {
			col.Fields.RemoveByName(f.GetName())
		})
	})
}

func eachSignInFactField(txApp core.App, change func(*core.Collection, core.Field)) error {
	for name, fields := range signInFactFields {
		col, err := txApp.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}

		for _, f := range fields {
			change(col, f())
		}

		// the validator refuses to drop a system field, and these are ours
		if err := txApp.SaveNoValidate(col); err != nil {
			return err
		}
	}

	return nil
}
