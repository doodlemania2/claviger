package core

import "github.com/doodlemania2/claviger/tools/types"

// orgMemberUpdateGuard is the update hook of org memberships: it keeps the last
// owner in place and stamps activeSince.
func orgMemberUpdateGuard(e *RecordEvent) error {
	// the stored state: Original() can be stale for a record instance
	// that was saved before (same reasoning as the audit hook)
	orig := e.Record.Original()
	if stored, err := e.App.FindRecordById(e.Record.Collection(), e.Record.Id); err == nil {
		orig = stored
	}

	if isActiveOrgOwner(orig) && !isActiveOrgOwner(e.Record) {
		if err := guardLastOwner(e.App, e.App.Context(), orig); err != nil {
			return err
		}
	}

	// recovery standing counts from the last time the membership turned
	// active (security review 2, H1)
	if orig.GetString("status") != OrgStatusActive && e.Record.GetString("status") == OrgStatusActive &&
		e.Record.Collection().Fields.GetByName("activeSince") != nil {
		e.Record.Set("activeSince", types.NowDateTime())
	}

	// whoever changes the status decides from then on: verifying a lapsed
	// single sign-on domain again must not undo it (sso/domain_lapse.go)
	if orig.GetString("ssoLapsedDomain") != "" && orig.GetString("status") != e.Record.GetString("status") {
		e.Record.Set("ssoLapsedDomain", "")
	}

	return e.Next()
}
