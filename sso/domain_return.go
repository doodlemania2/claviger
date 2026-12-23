package sso

import (
	"context"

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
// the password (nothing tells when it was set) and all sessions and API keys;
// an error anywhere rolls the whole sign-in back.
//
// The lapse began when the TXT record was last seen (_orgMembers.ssoLapsedSince),
// not when it was missed or when the grace period was over.
//
// A membership whose status somebody changed since has lost its mark and stays
// as it is. So does one whose account has an address at another domain now: that
// may be the address of whoever had the mailbox, and an administrator decides.
func comeBack(tx core.App, ctx context.Context, c *Connection, m, user *core.Record, id *Identity) error {
	id.returned = nil // the transaction may run again

	domain := m.GetString("ssoLapsedDomain")
	if domain == "" || m.GetString("status") != core.OrgStatusSuspended {
		return nil
	}

	if core.SSOEmailDomain(user.Email()) != domain {
		tx.Logger().Warn("A membership stays suspended after a domain lapse: the address of the account changed meanwhile", "member", m.Id)

		return nil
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

	if err := tx.WithContext(ctx).Save(user); err != nil {
		return err
	}

	status := core.OrgStatusActive

	if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Status: &status}); err != nil {
		return err
	}

	m.Set("status", status)
	m.Set("ssoLapsedDomain", "")

	id.returned = &lapseReturn{org: org, user: user, domain: domain, since: since, removed: removed}

	return core.WriteSSOAudit(tx, ctx, core.AuditActionSSOLapseReturn, core.CollectionNameOrgMembers, m.Id, map[string]any{
		"orgId": org.Id, "connection": c.Id, "domain": domain, "since": since.String(), "passwordReset": true,
		"passkeys": removed.Passkeys, "links": removed.Links, "totp": removed.TOTP, "recoveryCodes": removed.RecoveryCodes,
	})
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
