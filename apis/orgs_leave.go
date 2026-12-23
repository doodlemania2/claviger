package apis

import (
	"net/http"

	"github.com/doodlemania2/claviger/core"
)

// orgSuspendedLeave lets a suspended member leave: a suspended member is a 404
// everywhere else, so when the session lookup failed with sessionErr and the
// caller is deleting their own suspended membership, the leave goes through;
// otherwise sessionErr is returned.
func orgSuspendedLeave(e *core.RequestEvent, sessionErr error) error {
	o, m, ok := suspendedOwnMembership(e)
	if !ok {
		return sessionErr
	}

	// Leaving would delete the note of the lapse, and the next single sign-on
	// would make a new membership without the clean-up (sso/domain_return.go).
	if domain := core.MemberSuspendedByLapse(m); domain != "" {
		return e.Error(http.StatusConflict, "Your membership is suspended because your organization's claim to "+domain+
			" lapsed. Ask an administrator of the organization to remove it.", nil)
	}

	if rerr := core.RemoveOrgMember(e.App, auditContext(e), core.NewOrgActor(e.App, o, e.Auth), o, m); rerr != nil {
		return orgHTTP(e, rerr)
	}

	return e.NoContent(http.StatusNoContent)
}

// suspendedOwnMembership resolves the caller's own suspended membership named
// by the path, so that a suspended member can leave.
func suspendedOwnMembership(e *core.RequestEvent) (*core.Record, *core.Record, bool) {
	if e.Auth == nil || e.Request.Method != http.MethodDelete || APIKeyFromRequest(e) != nil {
		return nil, nil, false
	}

	org, err := core.FindOrg(e.App, e.Request.PathValue("id"))
	if err != nil {
		return nil, nil, false
	}

	m, err := e.App.FindRecordById(core.CollectionNameOrgMembers, e.Request.PathValue("member"))
	if err != nil || m.GetString("org") != org.Id || m.GetString("user") != e.Auth.Id ||
		m.GetString("status") != core.OrgStatusSuspended {
		return nil, nil, false
	}

	return org, m, true
}
