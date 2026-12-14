package core

import (
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// checkInvitationRoom refuses a new invitation when the org hit its hourly
// limit, the email already belongs to a member, or an invitation for it is
// already pending (inside the CreateInvitation transaction).
func checkInvitationRoom(txApp App, org *Record, email string) error {
	limit := orgSettingInt(org, "invitationsPerHour", InvitationsPerHour, 1, 200)

	recent, err := txApp.FindRecordsByFilter(CollectionNameInvitations, "org={:org} && created>{:since}", "", limit, 0,
		dbx.Params{"org": org.Id, "since": invitationStamp(time.Now().Add(-time.Hour))})
	if err != nil {
		return err
	}

	if len(recent) >= limit {
		return orgErr(429, "Too many invitations were created for this organization in the last hour. Try again later.")
	}

	if usersCol, uerr := OrgUserCollection(txApp); uerr == nil {
		if u, uerr := txApp.FindAuthRecordByEmail(usersCol, email); uerr == nil {
			if _, merr := FindOrgMember(txApp, org.Id, u.Id); merr == nil {
				return orgErr(409, "That person is already a member of the organization.")
			}
		}
	}

	if _, err := txApp.FindFirstRecordByFilter(CollectionNameInvitations, "org={:org} && email={:email} && status='pending'",
		dbx.Params{"org": org.Id, "email": email}); err == nil {
		return orgErr(409, "An invitation for that email is already pending. Resend it instead.")
	}

	return nil
}
