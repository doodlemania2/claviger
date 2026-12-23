package sso

import (
	"context"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// What the provider said about a person's groups (Identity.GroupsState).
//
// "No groups" and "I am not telling you the groups" look alike, and only the
// first may take a role away. Entra ID leaves the groups out when there are too
// many (overage), and says so with a marker; Google's OpenID Connect never sends
// any. A claim that is simply absent keeps its old meaning, no groups, because
// that is how Okta and Entra report a person who was removed from the last one.
const (
	GroupsListed      = "listed"
	GroupsAbsent      = "absent"
	GroupsOverage     = "overage"
	GroupsUnsupported = "unsupported"
)

const (
	googleIssuer = "https://accounts.google.com"
	// samlAttrGroupsLink is sent by Entra ID in place of the groups when a
	// person is in more than 150.
	samlAttrGroupsLink = "http://schemas.microsoft.com/claims/groups.link"

	groupsNoticeDays = 30
)

// oidcGroupsState reads the state from verified ID token claims.
func oidcGroupsState(c *Connection, claims map[string]any, groups []string) string {
	if len(groups) > 0 {
		return GroupsListed
	}

	// OpenID Connect "distributed claims": the claim exists, elsewhere
	if names, ok := claims["_claim_names"].(map[string]any); ok && names[c.GroupsClaim] != nil {
		return GroupsOverage
	}

	if c.GroupsClaim == "groups" && truthy(claims["hasgroups"]) {
		return GroupsOverage
	}

	if googleWithoutGroups(c) {
		return GroupsUnsupported
	}

	return GroupsAbsent
}

// googleWithoutGroups: a mapping on anything but hd cannot work with Google's
// OpenID Connect.
func googleWithoutGroups(c *Connection) bool {
	return c.Type == typeOIDC && strings.TrimRight(c.Issuer, "/") == googleIssuer && c.GroupsClaim != "hd"
}

func samlGroupsState(s samlSettings, attrs map[string][]string) string {
	switch {
	case len(attrs[s.GroupsAttribute]) > 0:
		return GroupsListed
	case len(attrs[samlAttrGroupsLink]) > 0 && strings.HasSuffix(strings.ToLower(s.GroupsAttribute), "groups"):
		return GroupsOverage
	}

	return GroupsAbsent
}

// wantedRole is the role the connection gives this person. known is false when
// the mapping needs groups that the provider withheld: the role is then only
// good for a new member, and says nothing about an existing one.
func wantedRole(c *Connection, id *Identity) (role string, known bool) {
	role = MapRole(c, id.Groups)
	if role == "" {
		role = c.DefaultRole
	}

	if role == "" {
		role = core.OrgRoleMember
	}

	// never owner, whatever a stored mapping says
	if role == core.OrgRoleOwner {
		role = core.OrgRoleAdmin
	}

	withheld := id.GroupsState == GroupsOverage || id.GroupsState == GroupsUnsupported

	return role, len(c.RoleMapping) == 0 || !withheld
}

// noteGroupsWithheld records that a sign-in could not follow the role mapping.
func noteGroupsWithheld(app core.App, ctx context.Context, c *Connection, user *core.Record, id *Identity, role string) error {
	app.Logger().Warn("The identity provider did not send the groups of a person; the role mapping was not applied",
		"connection", c.Id, "org", c.OrgId, "groups", id.GroupsState)

	return core.WriteSSOAudit(app, ctx, core.AuditActionSSOGroupsWithheld, core.CollectionNameSSOConnections, c.Id,
		map[string]any{"orgId": c.OrgId, "connection": c.Id, "user": user.Id, "groups": id.GroupsState, "role": role})
}

// ConnectionNotices lists what an administrator should know about a stored
// connection. The one about overage goes away by itself, 30 days after the last
// sign-in it happened to.
func ConnectionNotices(app core.App, rec *core.Record) []Notice {
	out := []Notice{}

	c, err := LoadConnection(app, rec)
	if err != nil || len(c.RoleMapping) == 0 {
		return out
	}

	if googleWithoutGroups(c) {
		return append(out, Notice{"groups_unsupported",
			"Google sends no groups over OpenID Connect, so the role mapping is not applied: new people get the default role and " +
				"existing members keep the role they have. Use the SAML connection type to send Google groups, or map on the claim hd."})
	}

	since := types.NowDateTime().Add(-groupsNoticeDays * 24 * time.Hour)

	n, err := app.CountRecords(core.CollectionNameAuditLog, dbx.HashExp{
		"targetCollection": core.CollectionNameSSOConnections, "targetId": rec.Id, "action": core.AuditActionSSOGroupsWithheld,
	}, dbx.NewExp("[[created]] >= {:since}", dbx.Params{"since": since.String()}))
	if err == nil && n > 0 {
		out = append(out, Notice{"groups_overage",
			"In the last 30 days the identity provider left out the groups of at least one person because there were too many. " +
				"The role mapping was not applied to them: new people got the default role and existing members kept the role they had, " +
				"even if they left a group. Limit the groups that are sent to the ones assigned to the application, or map on app roles."})
	}

	return out
}
