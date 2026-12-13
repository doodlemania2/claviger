package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit H2): _orgMembers.scimCreated records that this
// org's SCIM created the account, as opposed to linking one that already
// existed. Only a created account may have its email or name rewritten by SCIM.
//
// Rows that predate the field are all backfilled false. Nothing on the row or
// in the audit log proves that SCIM created the account rather than linked it
// (the old "created within five seconds" guess is also what an attacker gets by
// registering an account just before the SCIM call), and false is the safe
// side: SCIM then cannot rewrite the email or name of that account.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || members.Fields.GetByName("scimCreated") != nil {
			return nil
		}

		members.Fields.Add(&core.BoolField{Name: "scimCreated", System: true, Hidden: true})

		if err := txApp.Save(members); err != nil {
			return err
		}

		return nil
	}, func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || members.Fields.GetByName("scimCreated") == nil {
			return nil
		}

		members.Fields.RemoveByName("scimCreated")

		// the validator refuses to drop a system field, and this one is ours
		return txApp.SaveNoValidate(members)
	})
}
