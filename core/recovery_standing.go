package core

import "time"

// Fork-local: how long a membership must have stood before it counts for
// account recovery.

// RecoveryManualMembershipMinAge is how old a membership that an owner or
// admin created by hand (source "manual") must be before staff can vouch for
// its holder or confirm a second-person request. It stops one admin from
// adding a stranger to the org and recovering the account in the same breath.
// A SCIM membership that only linked an existing account (scimCreated false) is
// imposed the same way. Memberships from an accepted invitation, SSO or SCIM
// that created the account, and rows that predate the source field, are not
// delayed as recovery targets; as confirmers every fresh membership is. A fixed constant: it is a security floor,
// not a tuning knob.
const RecoveryManualMembershipMinAge = 14 * 24 * time.Hour

// recentManualMembership reports whether the membership gives its holder no
// standing yet as a recovery target: it was imposed (added by hand, or linked
// by SCIM onto an account SCIM did not create, which needs no consent from the
// person) less than RecoveryManualMembershipMinAge ago.
func recentManualMembership(m *Record) bool {
	if m == nil || time.Since(membershipStanding(m)) >= RecoveryManualMembershipMinAge {
		return false
	}

	switch m.GetString("source") {
	case OrgSourceManual:
		return true
	case OrgSourceSCIM:
		return !m.GetBool("scimCreated")
	}

	return false
}

// recentMembership reports whether the membership is younger than
// RecoveryManualMembershipMinAge whatever its source. Rows with no source
// predate the field and are not delayed.
func recentMembership(m *Record) bool {
	return m != nil && m.GetString("source") != "" &&
		time.Since(membershipStanding(m)) < RecoveryManualMembershipMinAge
}

// membershipStanding is when the membership started to count: the later of its
// creation and the last time it turned active from another status. A member
// added as suspended and activated much later has no standing from the days
// it spent suspended (security review 2, H1).
func membershipStanding(m *Record) time.Time {
	t := m.GetDateTime("created").Time()

	if a := m.GetDateTime("activeSince").Time(); a.After(t) {
		return a
	}

	return t
}

// recoveryTargetHasStanding reports whether the user is an active member whose
// membership is no imposed one: see RecoveryManualMembershipMinAge.
func recoveryTargetHasStanding(app App, org *Record, userId string) bool {
	m := ActiveOrgMember(app, org, userId)

	return m != nil && !recentManualMembership(m)
}

// requireRecoveryConfirmer refuses a confirmer who issued the request, is its
// target, or has no standing yet.
func requireRecoveryConfirmer(app App, org *Record, actor *OrgActor, rec *Record) error {
	if rec.GetString("issuedBy") == actor.Record.Id {
		return orgErr(403, "A different staff member must confirm.")
	}

	if rec.GetString("user") == actor.Record.Id {
		return orgErr(403, "You cannot confirm a recovery code for yourself.")
	}

	return requireConfirmerStanding(app, org, actor)
}

// requireConfirmerStanding refuses a confirmer whose membership is fresh,
// whatever its source: an invitation or a SCIM link is as cheap for an attacker
// as a manual add. A superuser needs no standing.
func requireConfirmerStanding(app App, org *Record, actor *OrgActor) error {
	if !actor.Superuser && recentMembership(ActiveOrgMember(app, org, actor.Record.Id)) {
		return orgErr(403, "A new membership needs two weeks of standing before it can confirm.")
	}

	return nil
}
