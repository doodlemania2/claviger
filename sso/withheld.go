package sso

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// A role that rests on groups the provider no longer lists must not last. A
// person can put themselves over the provider's group limit (self-service
// groups are enough), so "too many groups" would otherwise be a way to keep an
// admin role after losing the group it came from.
//
// _orgMembers.ssoGroupsAt is when the groups were last listed, and
// ssoGroupsWithheld the connection that has withheld them since ("" when it did
// not). withheldLimit after the last list, a role above the connection's default
// role is dropped to it: at the next sign-in, or by the daily job when there is
// none. Both fields are hidden and only written here.
//
// This is for overage only. Google never sends groups over OpenID Connect, so
// nobody can switch into that state, and a higher role there was given by hand.
const withheldLimit = 3 * 24 * time.Hour

const withheldNamed = 5 // people a notice names

// followsMapping: single sign-on manages the role of this member.
func followsMapping(m *core.Record) bool {
	return m.GetString("source") == core.OrgSourceSSO && m.GetString("role") != core.OrgRoleOwner
}

// setMemberSSO writes the hidden fields without touching the rest of the row.
func setMemberSSO(tx core.App, m *core.Record, data dbx.Params) error {
	for k, v := range data {
		m.Set(k, v)
	}

	_, err := tx.NonconcurrentDB().Update(core.CollectionNameOrgMembers, data, dbx.HashExp{"id": m.Id}).Execute()

	return err
}

// memberSignedIn keeps the state of a membership after a sign-in: a suspension
// by a lapsed domain ends (domain_return.go), and the groups were known or not.
func memberSignedIn(tx core.App, ctx context.Context, c *Connection, m, user *core.Record, id *Identity, known bool) error {
	if err := comeBack(tx, ctx, c, m, user, id); err != nil {
		return err
	}

	if known {
		return groupsKnown(tx, c, m, time.Now())
	}

	return groupsWithheld(tx, ctx, c, m, user, id, time.Now())
}

// groupsKnown records that the provider told the groups of a member.
func groupsKnown(tx core.App, c *Connection, m *core.Record, now time.Time) error {
	if !followsMapping(m) || (len(c.RoleMapping) == 0 && m.GetString("ssoGroupsWithheld") == "") {
		return nil
	}

	return setMemberSSO(tx, m, dbx.Params{"ssoGroupsAt": dateOf(now).String(), "ssoGroupsWithheld": "", "ssoDroppedRole": ""})
}

// groupsWithheld handles a sign-in without the groups that the mapping needs.
func groupsWithheld(tx core.App, ctx context.Context, c *Connection, m, user *core.Record, id *Identity, now time.Time) error {
	if err := noteGroupsWithheld(tx, ctx, c, user, id, m.GetString("role")); err != nil {
		return err
	}

	if id.GroupsState != GroupsOverage || !followsMapping(m) {
		return nil
	}

	data := dbx.Params{"ssoGroupsWithheld": c.Id}
	if m.GetDateTime("ssoGroupsAt").IsZero() { // a member from before the field, or a new one
		data["ssoGroupsAt"] = dateOf(now).String()
	}

	if err := setMemberSSO(tx, m, data); err != nil {
		return err
	}

	return dropWithheldRole(tx, ctx, c, m, now)
}

// dropWithheldRole takes an elevated role away once the limit is over.
func dropWithheldRole(tx core.App, ctx context.Context, c *Connection, m *core.Record, now time.Time) error {
	from, to := m.GetString("role"), defaultRole(c)

	if now.Sub(m.GetDateTime("ssoGroupsAt").Time()) < withheldLimit || core.OrgRoleRank(from) <= core.OrgRoleRank(to) {
		return nil
	}

	org, err := tx.FindRecordById(core.CollectionNameOrgs, m.GetString("org"))
	if err != nil {
		return err
	}

	if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Role: &to}); err != nil {
		return err
	}

	if err := setMemberSSO(tx, m, dbx.Params{"ssoDroppedRole": from}); err != nil {
		return err
	}

	tx.Logger().Warn("A role was dropped: the identity provider has not listed the groups of the member for days",
		"member", m.Id, "org", org.Id, "from", from, "to", to)

	return core.WriteSSOAudit(tx, ctx, core.AuditActionSSORoleSync, core.CollectionNameOrgMembers, m.Id,
		map[string]any{"orgId": org.Id, "connection": c.Id, "from": from, "to": to, "reason": "groups_withheld"})
}

// DropWithheldRoles is the daily job for the members who did not sign in again.
func DropWithheldRoles(app core.App, ctx context.Context, now time.Time) error {
	rows, err := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"ssoGroupsWithheld!='' && source='sso' && role!='owner' && ssoGroupsAt<={:t}", "", 0, 0,
		dbx.Params{"t": dateOf(now.Add(-withheldLimit)).String()})
	if err != nil {
		return err
	}

	var errs []error

	for _, row := range rows {
		errs = append(errs, app.RunInTransaction(func(tx core.App) error {
			m, err := tx.FindRecordById(core.CollectionNameOrgMembers, row.Id)
			if err != nil || m.GetString("ssoGroupsWithheld") == "" || !followsMapping(m) {
				return nil //nolint:nilerr // left, or signed in with groups meanwhile
			}

			c, err := FindConnection(tx, m.GetString("ssoGroupsWithheld"))
			if err != nil { // deleted: what it gave ends as well
				c = &Connection{Id: m.GetString("ssoGroupsWithheld")}
			}

			return dropWithheldRole(tx, ctx, c, m, now)
		}))
	}

	return errors.Join(errs...)
}

// withheldNotices name the members whose groups a connection withholds now:
// the ones who still have their role, and the ones who lost it.
func withheldNotices(app core.App, c *Connection) []Notice {
	rows, err := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"org={:o} && ssoGroupsWithheld={:c} && source='sso' && role!='owner'", "ssoGroupsAt", 0, 0,
		dbx.Params{"o": c.OrgId, "c": c.Id})
	if err != nil {
		return nil
	}

	const fix = "In Entra ID, emit only the \"groups assigned to the application\", or map on app roles."

	var keep, lost []string

	for _, m := range rows {
		if was := m.GetString("ssoDroppedRole"); core.OrgRoleRank(was) > core.OrgRoleRank(m.GetString("role")) {
			lost = append(lost, fmt.Sprintf("%s (was %s)", memberName(app, m), was))
		} else {
			keep = append(keep, fmt.Sprintf("%s (%s, groups last listed %s)", memberName(app, m), m.GetString("role"),
				m.GetDateTime("ssoGroupsAt").Time().Format(time.DateOnly)))
		}
	}

	var out []Notice

	if len(keep) > 0 {
		out = append(out, Notice{"groups_overage",
			"The identity provider leaves out the groups of these people because there are too many: " + someNames(keep) +
				". The role mapping cannot be applied to them: they keep their role until 3 days after the groups were last listed, " +
				"then a role above the default role is dropped. " + fix})
	}

	if len(lost) > 0 {
		out = append(out, Notice{"groups_overage_demoted",
			"These people lost their role, because the identity provider has left out their groups for more than 3 days: " + someNames(lost) +
				". A role given by hand is dropped again while the groups are left out. " + fix +
				" They get their role back at the next sign-in with groups."})
	}

	return out
}

func memberName(app core.App, m *core.Record) string {
	if u, err := core.FindOrgUser(app, m.GetString("user")); err == nil && u.Email() != "" {
		return u.Email()
	}

	return m.GetString("user")
}

func someNames(names []string) string {
	if n := len(names) - withheldNamed; n > 0 {
		names = append(names[:withheldNamed:withheldNamed], fmt.Sprintf("and %d more", n))
	}

	return strings.Join(names, ", ")
}

func dateOf(t time.Time) types.DateTime {
	d, _ := types.ParseDateTime(t)

	return d
}
