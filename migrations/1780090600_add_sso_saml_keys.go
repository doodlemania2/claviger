package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (Claviger #92): _ssoConnections.samlKeys, the service provider
// keys of a SAML connection (request signing and assertion decryption), sealed
// like clientSecret. Empty (every connection that exists today) means "no
// keys": requests are not signed and encrypted assertions are refused.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNameSSOConnections)
		if err != nil || col.Fields.GetByName("samlKeys") != nil {
			return nil
		}

		// two generations of two RSA pairs, base64 twice, are about 35 kB
		col.Fields.Add(&core.TextField{Name: "samlKeys", System: true, Hidden: true, Max: 200000})

		return txApp.Save(col)
	}, func(txApp core.App) error {
		return dropFields(txApp, core.CollectionNameSSOConnections, "samlKeys")
	})
}

// dropFields removes fork-owned system fields again (a down migration).
func dropFields(txApp core.App, collection string, names ...string) error {
	col, err := txApp.FindCollectionByNameOrId(collection)
	if err != nil {
		return nil
	}

	for _, n := range names {
		col.Fields.RemoveByName(n)
	}

	// the validator refuses to drop a system field, and these are ours
	return txApp.SaveNoValidate(col)
}
