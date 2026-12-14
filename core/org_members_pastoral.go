package core

import (
	"context"
	"slices"
)

// Fork-local: the pastoral-tag and added-notice helpers behind AddOrgMember and
// UpdateOrgMember, kept apart so those two stay under the size caps.

// OrgMemberAddedNotice is what OrgMemberAddedNotifier sends: the person an
// owner or admin added by hand, and who did it.
type OrgMemberAddedNotice struct {
	Org    *Record
	Person *Record
	// AddedBy is the display name or email of whoever added the person ("" when unknown).
	AddedBy string
}

// OrgMemberAddedNotifier emails the person a notice that an org added them. The
// mails package sets it (core cannot import it); nil means no email is sent. A
// failure is logged, never returned: the membership exists either way.
var OrgMemberAddedNotifier func(app App, n *OrgMemberAddedNotice) error

// notifyOrgMemberAdded tells a person that an owner or admin added them by hand
// (security review 4): without it a patient admin could add a stranger and wait
// out the recovery delay unseen. Memberships the person made themself (an
// accepted invitation) and SCIM or SSO ones are not announced.
func notifyOrgMemberAdded(app App, actor *OrgActor, org, user *Record) {
	if OrgMemberAddedNotifier == nil || actor.System || (actor.Record != nil && actor.Record.Id == user.Id) {
		return
	}

	by := ""
	if actor.Record != nil {
		if by = actor.Record.GetString("name"); by == "" {
			by = actor.Record.Email()
		}
	}

	if err := OrgMemberAddedNotifier(app, &OrgMemberAddedNotice{Org: org, Person: user, AddedBy: by}); err != nil {
		app.Logger().Warn("failed to send the org member added notice", "org", org.Id, "error", err)
	}
}

// checkPastoralTagGrant refuses the grant of a pastoral tag (PastoralTags) that
// a membership did not carry before. Policy: clergy, care-team and moderator
// are granted only by a superuser or by an org owner and never to the owner's
// own membership; breakglass only by a superuser. An admin and the system actor
// (SCIM) cannot grant any of them, so the admin and SCIM routes no longer mint
// pastoral readers. It does not stop an owner from tagging or inviting a second
// account of their own (the owner is trusted with the grant); the same check
// runs when an invitation is created. Removing a tag is not restricted.
func checkPastoralTagGrant(actor *OrgActor, member *Record, names, before []string) error {
	for _, name := range names {
		if !slices.Contains(PastoralTags, name) || slices.Contains(before, name) {
			continue
		}

		switch {
		case actor.Superuser:
		case name == PastoralTagBreakGlass:
			return orgErr(403, "Only a superuser can grant the "+name+" tag.")
		case actor.System || actor.Role != OrgRoleOwner:
			return orgErr(403, "Only an organization owner can grant the "+name+" tag.")
		case actor.isSelf(member):
			return orgErr(403, "You cannot give yourself the "+name+" tag.")
		}
	}

	return nil
}

// normalizeOrgMemberInput fills the defaults of a new membership and checks
// the role and status against the actor.
func normalizeOrgMemberInput(actor *OrgActor, in *OrgMemberInput) error {
	if in.Role == "" {
		in.Role = OrgRoleMember
	}

	if in.Status == "" {
		in.Status = OrgStatusActive
	}

	if in.Source == "" {
		in.Source = OrgSourceManual
	}

	if !validRole(in.Role) {
		return orgErr(400, "Invalid role.")
	}

	if !validStatus(in.Status) {
		return orgErr(400, "Invalid status.")
	}

	if OrgRoleRank(in.Role) > actor.rank() {
		return orgErr(403, "You cannot grant a role above your own.")
	}

	return nil
}

// fillNewOrgMember sets the fields of a new membership (inside the transaction
// of AddOrgMember); tags are the resolved tag ids.
func fillNewOrgMember(actor *OrgActor, member, org, user *Record, in OrgMemberInput, tags []string, col *Collection) error {
	member.Set("org", org.Id)
	member.Set("user", user.Id)

	// pastoral tags on a hand-made membership follow the same policy as
	// UpdateOrgMember; the system actor (invitation accept) carries tags the
	// inviter already set, see the report on invitations
	if !actor.System {
		if err := checkPastoralTagGrant(actor, member, in.Tags, nil); err != nil {
			return err
		}
	}

	member.Set("role", in.Role)
	member.Set("status", in.Status)
	member.Set("source", in.Source)
	member.Set("tags", tags)

	if in.ExternalId != "" {
		member.Set("externalId", in.ExternalId)
	}

	if in.SCIMCreated && col.Fields.GetByName("scimCreated") != nil {
		member.Set("scimCreated", true)
	}

	return nil
}

// validateOrgMemberPatch checks the role and status of a membership patch
// against the actor.
func validateOrgMemberPatch(actor *OrgActor, member *Record, patch OrgMemberPatch) error {
	if patch.Role != nil {
		if !validRole(*patch.Role) {
			return orgErr(400, "Invalid role.")
		}

		if OrgRoleRank(*patch.Role) > actor.rank() {
			return orgErr(403, "You cannot grant a role above your own.")
		}
	}

	if patch.Status != nil {
		if !validStatus(*patch.Status) {
			return orgErr(400, "Invalid status.")
		}

		if actor.isSelf(member) && *patch.Status != member.GetString("status") {
			return orgErr(403, "You cannot change your own status.")
		}
	}

	return nil
}

// setOrgMemberTags resolves and sets the tags of a membership, refusing a
// pastoral tag the actor may not grant.
func setOrgMemberTags(txApp App, ctx context.Context, actor *OrgActor, org, fresh *Record, names []string) error {
	tags, err := ResolveOrgTags(txApp, ctx, org, names)
	if err != nil {
		return err
	}

	before := OrgTagNames(txApp, fresh)

	fresh.Set("tags", tags)

	return checkPastoralTagGrant(actor, fresh, OrgTagNames(txApp, fresh), before)
}
