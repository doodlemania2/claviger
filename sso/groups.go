package sso

import (
	"context"
	"strings"

	"github.com/doodlemania2/claviger/core"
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
// good for a new member, and says nothing about an existing one (withheld.go).
func wantedRole(c *Connection, id *Identity) (role string, known bool) {
	if len(c.RoleMapping) > 0 && (id.GroupsState == GroupsOverage || id.GroupsState == GroupsUnsupported) {
		return lowestRole(c), false
	}

	if role = MapRole(c, id.Groups); role == "" {
		return defaultRole(c), true
	}

	return neverOwner(role), true
}

// defaultRole is the role without any mapped group.
func defaultRole(c *Connection) string {
	if c.DefaultRole == "" {
		return core.OrgRoleMember
	}

	return neverOwner(c.DefaultRole)
}

// lowestRole is the least that the groups could have said.
func lowestRole(c *Connection) string {
	low := defaultRole(c)

	for _, role := range c.RoleMapping {
		if r := core.OrgRoleRank(role); r > 0 && r < core.OrgRoleRank(low) {
			low = role
		}
	}

	return low
}

// neverOwner holds whatever a stored connection says.
func neverOwner(role string) string {
	if role == core.OrgRoleOwner {
		return core.OrgRoleAdmin
	}

	return role
}

// noteGroupsWithheld records that a sign-in could not follow the role mapping.
func noteGroupsWithheld(app core.App, ctx context.Context, c *Connection, user *core.Record, id *Identity, role string) error {
	app.Logger().Warn("The identity provider did not send the groups of a person; the role mapping was not applied",
		"connection", c.Id, "org", c.OrgId, "groups", id.GroupsState)

	return core.WriteSSOAudit(app, ctx, core.AuditActionSSOGroupsWithheld, core.CollectionNameSSOConnections, c.Id,
		map[string]any{"orgId": c.OrgId, "connection": c.Id, "user": user.Id, "groups": id.GroupsState, "role": role})
}

// ConnectionNotices lists what an administrator should know about a stored connection.
func ConnectionNotices(app core.App, rec *core.Record) []Notice {
	out := []Notice{}

	out = append(out, unsealedNotice(rec)...)

	c, err := LoadConnection(app, rec)
	if err != nil {
		return out
	}

	out = append(out, lapsedMembersNotice(app, c)...)

	if out = append(out, lastOwnerNotice(app, c)...); len(c.RoleMapping) == 0 {
		return out
	}

	if googleWithoutGroups(c) {
		return append(out, Notice{"groups_unsupported",
			"Google sends no groups over OpenID Connect, so the role mapping is not applied: new people get the lowest role that the default role " +
				"and the mapping name, and existing members keep the role they have. Use the SAML connection type to send Google groups, or map on the claim hd."})
	}

	return append(out, withheldNotices(app, c)...)
}
