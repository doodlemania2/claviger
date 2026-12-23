package core

import (
	"slices"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (Claviger #92): the single sign-on connections an organization has
// deleted, in the hidden field _orgs.ssoRetiredConnections.
//
// The accounts keep their links ("sso:<connection id>" in _externalAuths), and
// an account linked to ANOTHER organization's connection must not be linked by
// its address (sso/domain_lapse.go). So whose a deleted connection was has to
// outlive it, and the audit log, which is pruned and optional.

const (
	orgFieldRetiredSSO      = "ssoRetiredConnections"
	ssoExternalAuthProvider = "sso:"
)

func (app *BaseApp) registerSSOHooks() {
	app.OnRecordDeleteExecute(CollectionNameSSOConnections).Bind(&hook.Handler[*RecordEvent]{
		Id: "__pbSSORetireConnection__",
		Func: func(e *RecordEvent) error {
			if err := retireSSOConnection(e.App, e.Record.GetString("org"), e.Record.Id); err != nil {
				return err
			}

			return e.Next()
		},
	})
}

// RetiredSSOConnections returns the ids of the connections org has deleted.
func RetiredSSOConnections(org *Record) []string {
	var ids []string
	_ = org.UnmarshalJSONField(orgFieldRetiredSSO, &ids)

	return ids
}

func retireSSOConnection(app App, orgId, connection string) error {
	org, err := app.FindRecordById(CollectionNameOrgs, orgId)
	if err != nil || org.Collection().Fields.GetByName(orgFieldRetiredSSO) == nil {
		return nil //nolint:nilerr // the organization itself is gone
	}

	ids := RetiredSSOConnections(org)
	if slices.Contains(ids, connection) {
		return nil
	}

	org.Set(orgFieldRetiredSSO, append(ids, connection))

	return app.UnsafeWithoutHooks().SaveNoValidate(org)
}

// BackfillRetiredSSOConnections finds out whose the connections were that an
// earlier version deleted. The migration runs it once. The audit entry of a
// link answers; without one, so does a person whose only single sign-on link is
// to that connection and who has a single sign-on membership, because it can
// only have come from there. A connection for which that names no organization,
// or more than one, stays unknown.
func BackfillRetiredSSOConnections(app App) error {
	links, err := app.FindRecordsByFilter(CollectionNameExternalAuths, "provider ~ {:p}", "", 0, 0,
		dbx.Params{"p": ssoExternalAuthProvider + "%"})
	if err != nil {
		return err
	}

	perUser := map[string]int{}
	users := map[string][]string{} // deleted connection => linked users

	for _, l := range links {
		perUser[l.GetString("recordRef")]++

		id := strings.TrimPrefix(l.GetString("provider"), ssoExternalAuthProvider)
		if _, err := app.FindRecordById(CollectionNameSSOConnections, id); err != nil {
			users[id] = append(users[id], l.GetString("recordRef"))
		}
	}

	for id, linked := range users {
		org := auditedSSOConnectionOrg(app, id)
		if org == "" {
			sole := slices.DeleteFunc(linked, func(u string) bool { return perUser[u] != 1 })
			org = commonSSOOrg(app, sole)
		}

		if org == "" {
			continue
		}

		if err := retireSSOConnection(app, org, id); err != nil {
			return err
		}
	}

	return nil
}

func auditedSSOConnectionOrg(app App, connection string) string {
	if !auditAvailable(app) {
		return ""
	}

	rows, _ := app.FindRecordsByFilter(CollectionNameAuditLog, "(action={:link} || action={:jit}) && meta ~ {:c}", "", 1, 0,
		dbx.Params{"link": AuditActionSSOLink, "jit": AuditActionSSOJIT, "c": connection})
	if len(rows) == 0 {
		return ""
	}

	meta := map[string]any{}
	_ = rows[0].UnmarshalJSONField("meta", &meta)

	if meta["connection"] != connection {
		return ""
	}

	org, _ := meta["orgId"].(string)

	return org
}

// commonSSOOrg is the one organization that the users have a single sign-on
// membership in, "" when there is none or more than one.
func commonSSOOrg(app App, users []string) string {
	found := ""

	for _, u := range users {
		rows, _ := app.FindRecordsByFilter(CollectionNameOrgMembers, "user={:u} && source={:s}", "", 0, 0,
			dbx.Params{"u": u, "s": OrgSourceSSO})

		for _, m := range rows {
			org := m.GetString("org")
			if found != "" && found != org {
				return ""
			}

			found = org
		}
	}

	return found
}
