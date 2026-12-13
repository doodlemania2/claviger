package migrations

import (
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local (security audit L5): the records API list and view rules of
// _orgMembers matched any active member of the org against every row of it,
// suspended people and the SCIM externalId included, while the dedicated
// /api/orgs/{id}/members route shows non-managers active co-members only and
// no externalId. This applies the route's projection to the records API:
// non-managers see active rows only, and externalId is hidden (superusers,
// Go code and SCIM still read it).
//
// Only a rule that is exactly the text the orgs migration wrote is rewritten;
// a rule somebody edited is left alone. No down step: the old text is the
// weaker one.
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		members, err := txApp.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
		if err != nil {
			return nil
		}

		const live = `@request.auth.id != "" && org.archived = false && ` +
			`org._orgMembers_via_org.user ?= @request.auth.id && org._orgMembers_via_org.status ?= "active"`

		const managed = live + ` && (status = "active" || ` +
			`org._orgMembers_via_org.role ?= "owner" || org._orgMembers_via_org.role ?= "admin")`

		changed := false

		for _, r := range []**string{&members.ListRule, &members.ViewRule} {
			if *r != nil && **r == live {
				*r = types.Pointer(managed)
				changed = true
			}
		}

		if f, ok := members.Fields.GetByName("externalId").(*core.TextField); ok && !f.Hidden {
			f.Hidden = true
			changed = true
		}

		if !changed {
			return nil
		}

		return txApp.SaveNoValidate(members)
	}, func(txApp core.App) error {
		return nil
	})
}
