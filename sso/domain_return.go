package sso

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tools/routine"
	"github.com/doodlemania2/claviger/tools/types"
)

// The return of a member whose membership a lapsed domain suspended
// (domain_lapse.go).

// lapseReturn is what the person is told once the sign-in is stored.
type lapseReturn struct {
	org, user *core.Record
	domain    string
	since     types.DateTime
	removed   core.CredentialsRemoved
}

// comeBack ends the suspension of an earlier lapse, at a sign-in through the
// organization's own connection. Verifying the domain is not enough: whoever
// had the mailbox during the lapse could get into the account and leave a way
// back in. So everything that was added since the lapse began goes first, with
// the password and the number for text message sign-in (nothing tells when they
// were set) and all sessions and API keys;
// an error anywhere rolls the whole sign-in back.
//
// The lapse began when the TXT record was last seen (_orgMembers.ssoLapsedSince),
// not when it was missed or when the grace period was over.
//
// The address of the account must be at a domain that the organization holds a
// verified claim for by now: the lapsed one again, or another one after the
// address was changed. It is not enough that the provider asserts such an
// address, because whoever has the mailbox of the account can reset its
// password. The sign-in is refused otherwise, and lapsedMembersNotice tells the
// administrators what to do.
//
// A membership whose status somebody changed since has lost its mark and stays
// as it is.
func comeBack(tx core.App, ctx context.Context, c *Connection, m, user *core.Record, id *Identity) error {
	id.returned = nil // the transaction may run again

	domain := core.MemberSuspendedByLapse(m)
	if domain == "" {
		return nil
	}

	if !core.OrgHoldsSSODomain(tx, m.GetString("org"), core.SSOEmailDomain(user.Email())) {
		return newErr(http.StatusForbidden, "address_lapsed",
			"The account has an address at a domain that the organization no longer proves to own, so the membership stays suspended.")
	}

	org, err := tx.FindRecordById(core.CollectionNameOrgs, m.GetString("org"))
	if err != nil {
		return err
	}

	since := m.GetDateTime("ssoLapsedSince")

	removed, err := core.RemoveCredentialsSince(tx.WithContext(ctx), user, since.Time(), ExternalAuthProvider(c.Id), id.Subject)
	if err != nil {
		return err
	}

	user.SetRandomPassword() // and a new token key

	if removed.Phone, err = resetPhone(tx, ctx, user, id); err != nil {
		return err
	}

	dropped, putBack, err := saveKeepingLink(tx, ctx, c, user, id.Subject)
	if err != nil {
		return err
	}

	removed.Links += dropped
	status := core.OrgStatusActive

	if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Status: &status, LapseSettled: true}); err != nil {
		return err
	}

	m.Set("status", status)
	m.Set("ssoLapsedDomain", "")

	id.returned = &lapseReturn{org: org, user: user, domain: domain, since: since, removed: removed}

	return core.WriteSSOAudit(tx, ctx, core.AuditActionSSOLapseReturn, core.CollectionNameOrgMembers, m.Id, map[string]any{
		"orgId": org.Id, "connection": c.Id, "domain": domain, "since": since.String(), "passwordReset": true,
		"passkeys": removed.Passkeys, "links": removed.Links, "totp": removed.TOTP, "recoveryCodes": removed.RecoveryCodes,
		"phone": removed.Phone, "linkPutBack": putBack,
	})
}

// resetPhone takes the text message sign-in away. A number that has to stay is
// refused only on an account with a verified address (without one, its first code
// takes the account over, which drops the memberships), so the address is marked
// verified when the provider vouches for it.
func resetPhone(tx core.App, ctx context.Context, user *core.Record, id *Identity) (core.PhoneReset, error) {
	out, err := core.ResetSMSPhone(tx.WithContext(ctx), user)
	if errors.Is(err, core.ErrPhoneNotResettable) {
		return out, newErr(http.StatusConflict, "phone_not_resettable", err.Error()).asFault(true)
	}

	if out == core.PhoneResetUnconfirmed && id.EmailVerified && strings.EqualFold(strings.TrimSpace(id.Email), user.Email()) {
		user.SetVerified(true)
	}

	return out, err
}

// saveKeepingLink saves the account of a person who comes back. When that marks
// the address verified, a hook deletes every linked sign-in of the account
// (core/external_auth_model.go). The one of this connection was used just now
// and is put back, with its age and origin; the number of the others is
// returned, for the audit entry and the mail, and whether a link was put back.
func saveKeepingLink(tx core.App, ctx context.Context, c *Connection, user *core.Record, subject string) (dropped int, putBack bool, err error) {
	var links []*core.ExternalAuth

	if user.Verified() && !user.Original().Verified() {
		if links, err = tx.FindAllExternalAuthsByRecord(user); err != nil {
			return 0, false, err
		}
	}

	if err := tx.WithContext(ctx).Save(user); err != nil {
		return 0, false, err
	}

	for _, old := range links {
		if old.Provider() != ExternalAuthProvider(c.Id) || old.ProviderId() != subject {
			dropped++
			continue
		}

		if err := putLinkBack(tx, ctx, old); err != nil {
			return 0, false, err
		}

		putBack = true
	}

	return dropped, putBack, nil
}

// putLinkBack stores a deleted link again, without hooks like linkExternalAuth.
func putLinkBack(tx core.App, ctx context.Context, old *core.ExternalAuth) error {
	raw := tx.UnsafeWithoutHooks()

	ea := core.NewExternalAuth(raw)
	ea.Id = core.GenerateDefaultRandomId()
	ea.SetCollectionRef(old.CollectionRef())
	ea.SetRecordRef(old.RecordRef())
	ea.SetProvider(old.Provider())
	ea.SetProviderId(old.ProviderId())
	core.SetExternalAuthOrigin(ea, old, false)

	return raw.WithContext(ctx).SaveNoValidate(ea)
}

// provisionAndTell is ProvisionLogin, and the mail to a person who came back.
func provisionAndTell(app core.App, ctx context.Context, ip string, c *Connection, id *Identity) (*Outcome, error) {
	out, err := ProvisionLogin(app, ctx, ip, c, id)
	if err != nil || id.returned == nil {
		return out, err
	}

	r := id.returned

	routine.FireAndForget(func() { // a slow mail server does not hold up the sign-in
		if err := mails.SendSSOLapseReturnNotice(app, &mails.SSOLapseReturnNotice{
			Org: r.org, User: r.user, Domain: r.domain, Since: r.since.Time(), Removed: r.removed,
		}); err != nil {
			app.Logger().Warn("A person was not told that a domain lapse removed sign-in methods", "recordId", r.user.Id, "error", err)
		}
	})

	return out, nil
}

// lapsedMembersNotice names the members who cannot come back yet (comeBack).
func lapsedMembersNotice(app core.App, c *Connection) []Notice {
	rows, err := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"org={:o} && status='suspended' && ssoLapsedDomain!=''", "created", 0, 0, dbx.Params{"o": c.OrgId})
	if err != nil {
		return nil
	}

	names, held := []string{}, map[string]bool{}

	for _, m := range rows {
		u, err := core.FindOrgUser(app, m.GetString("user"))
		if err != nil {
			continue
		}

		domain := core.SSOEmailDomain(u.Email())
		if _, ok := held[domain]; !ok {
			held[domain] = core.OrgHoldsSSODomain(app, c.OrgId, domain)
		}

		if !held[domain] {
			names = append(names, memberName(app, m))
		}
	}

	if len(names) == 0 {
		return nil
	}

	return []Notice{{"lapsed_members", "These people stay suspended after a domain lapse, because the address of their account is at a domain that " +
		"this organization has not verified: " + someNames(names) + ". Verify that domain again, or, if it is no longer yours, have a superuser " +
		"change the address of each account to a domain that you have verified. They come back at their next single sign-on. Do not reactivate " +
		"them by hand before that: whoever receives the mail of the old address can sign in to the account."}}
}

// markLapsed notes on a suspended membership which lapse did it.
func markLapsed(tx core.App, m, claim *core.Record, since types.DateTime) error {
	return setMemberSSO(tx, m, dbx.Params{"ssoLapsedDomain": claim.GetString("domain"), "ssoLapsedSince": since.String()})
}

// lastFound is when the record of a claim was last known to be there, for a
// claim whose next check does not find it. Zero when nothing tells.
func lastFound(claim *core.Record) types.DateTime {
	checked, verified := claim.GetDateTime("lastCheckedAt"), claim.GetDateTime("verifiedAt")

	if checked.Time().After(verified.Time()) {
		return checked
	}

	return verified
}
