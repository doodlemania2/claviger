package core

import "ganigeorgiev.com/pocketbase/dbx"

// Fork-local (Claviger #92): a membership that a lapsed single sign-on domain
// suspended (_orgMembers.ssoLapsedDomain, sso/domain_lapse.go) is not
// reactivated like another one: whoever owns the domain now may be able to
// open the account.

// MemberSuspendedByLapse returns the domain whose lapse suspended a membership
// ("" when that is not the case).
func MemberSuspendedByLapse(m *Record) string {
	if m.GetString("status") != OrgStatusSuspended {
		return ""
	}

	return m.GetString("ssoLapsedDomain")
}

// OrgHoldsSSODomain reports whether org holds a verified claim for domain now.
func OrgHoldsSSODomain(app App, org, domain string) bool {
	if domain == "" {
		return false
	}

	n, err := app.CountRecords(CollectionNameSSODomains, dbx.HashExp{"org": org, "domain": domain, "status": SSODomainVerified})

	return err == nil && n > 0
}

// patchOrgMemberStatus sets the status of a patch. Ending the suspension of a
// lapse needs LapseSettled: a person is told what it opens, and a directory
// (SCIM repeats "active" at every sync) cannot do it at all.
func patchOrgMemberStatus(app App, actor *OrgActor, m *Record, patch OrgMemberPatch) error {
	if patch.Status == nil {
		return nil
	}

	domain := MemberSuspendedByLapse(m)
	if domain == "" || *patch.Status != OrgStatusActive || patch.LapseSettled {
		m.Set("status", *patch.Status)

		return nil
	}

	if actor.System {
		app.Logger().Warn("A membership stays suspended after a domain lapse, although the directory says active: the person has to sign in",
			"member", m.Id, "domain", domain)

		return nil
	}

	return orgErr(409, "This membership is suspended because the claim to "+domain+" lapsed. Somebody else may have received the mail of this "+
		"person, and may still: they could sign in to the account and get this role. Better: verify "+domain+" again, or have the address of the "+
		"account changed to a domain that the organization has verified, and let the person sign in through single sign-on. Reactivating by hand "+
		"removes no passkey, linked account or password that was added meanwhile. To do it anyway, confirm it (confirmLapsedDomain).")
}
