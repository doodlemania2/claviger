package migrations

import (
	"github.com/doodlemania2/claviger/core"
)

// Fork-local (security review 2, H1): _orgMembers.activeSince is the time a
// membership last turned active from another status (set by the update hook).
// A membership that was active from its creation leaves it empty and is dated
// by `created`. Recovery measures its two-week standing from the later of the
// two, so an admin cannot add someone as suspended, wait, and flip them active.
// No backfill is needed: an empty value means "dated by created".
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || members.Fields.GetByName("activeSince") != nil {
			return nil
		}

		members.Fields.Add(&core.DateField{Name: "activeSince", System: true, Hidden: true})

		if err := txApp.Save(members); err != nil {
			return err
		}

		return nil
	}, func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil || members.Fields.GetByName("activeSince") == nil {
			return nil
		}

		members.Fields.RemoveByName("activeSince")

		// the validator refuses to drop a system field, and this one is ours
		return txApp.SaveNoValidate(members)
	})
}
