package migrations

import (
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security audit H2): _orgMembers.scimCreated records that this
// org's SCIM created the account, as opposed to linking one that already
// existed. Only a created account may have its email or name rewritten by SCIM.
//
// Rows that predate the field are backfilled with a heuristic: a SCIM
// membership whose user record was created in the same moment (the two are
// saved in one transaction) is taken as SCIM-created. A linked account was
// older than the membership, so it stays false and out of SCIM's reach.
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

		rows, err := txApp.FindAllRecords(core.CollectionNameOrgMembers, dbx.HashExp{"source": core.OrgSourceSCIM})
		if err != nil {
			return err
		}

		users, uErr := core.OrgUserCollection(txApp)

		for _, m := range rows {
			if uErr != nil {
				break
			}

			u, err := txApp.FindRecordById(users, m.GetString("user"))
			if err != nil {
				continue
			}

			gap := m.GetDateTime("created").Time().Sub(u.GetDateTime("created").Time())
			if gap < 0 {
				gap = -gap
			}

			if gap <= 5*time.Second {
				m.Set("scimCreated", true)

				if err := txApp.SaveNoValidate(m); err != nil {
					return err
				}
			}
		}

		return nil
	}, func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || members.Fields.GetByName("scimCreated") == nil {
			return nil
		}

		members.Fields.RemoveByName("scimCreated")

		return txApp.Save(members)
	})
}
