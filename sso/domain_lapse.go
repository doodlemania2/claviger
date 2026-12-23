package sso

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
)

// Somebody else may own a domain after its claim lapsed: they receive its mail
// and can verify it for an organization of their own. Two things keep the
// people of the first organization from being handed over with it:
//
//   - The lapse suspends the memberships that single sign-on gave to addresses
//     of the domain (_orgMembers.ssoLapsedDomain says which). After the
//     organization has verified the domain again, each comes back at that
//     person's next sign-in through its connection. The last active owner is
//     never suspended.
//   - An account that is linked to another organization's connection is not
//     linked by its address again (checkEmailLink).
//
// Neither stops the new owner of a mailbox from using the ordinary recovery of
// an ACCOUNT (docs/inbound-sso.md, "When the DNS record disappears").

func lapseDomain(app core.App, ctx context.Context, rec *core.Record, now time.Time) (*core.Record, error) {
	var out *core.Record

	lapsed := false
	to := domainNoticeRecipients(app, rec) // before some of them are suspended

	err := app.RunInTransaction(func(tx core.App) error {
		lapsed = false

		r, err := tx.FindRecordById(core.CollectionNameSSODomains, rec.Id)
		if err != nil {
			return err
		}

		if out = r; r.GetString("status") != core.SSODomainVerified {
			return nil // changed meanwhile
		}

		clearMissing(r)
		r.Set("status", core.SSODomainPending)
		r.Set("lapsedAt", dateOf(now))

		if err := tx.WithContext(ctx).Save(r); err != nil {
			return err
		}

		suspended, kept, err := suspendLapsed(tx, ctx, r)
		if err != nil {
			return err
		}

		lapsed = true

		return core.WriteSSOAudit(tx, ctx, core.AuditActionSSODomainLapsed, core.CollectionNameSSODomains, r.Id, map[string]any{
			"orgId": r.GetString("org"), "domain": r.GetString("domain"), "connection": r.GetString("connection"),
			"suspended": suspended, "lastOwnerKept": kept,
		})
	})
	if err != nil || !lapsed {
		return out, err
	}

	app.Logger().Warn("A domain claim lapsed: its TXT record stayed away for the whole grace period", "domain", out.GetString("domain"))
	mailDomainNotice(app, out, to, true, now)

	return out, nil
}

// suspendLapsed suspends the active memberships that single sign-on gave to
// addresses of the claim's domain. kept is the membership of the last active
// owner when that would have been one of them.
func suspendLapsed(tx core.App, ctx context.Context, claim *core.Record) (suspended int, kept string, err error) {
	org, err := tx.FindRecordById(core.CollectionNameOrgs, claim.GetString("org"))
	if err != nil {
		return 0, "", err
	}

	rows, err := tx.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"org={:o} && source='sso' && status='active'", "created", 0, 0, dbx.Params{"o": org.Id})
	if err != nil {
		return 0, "", err
	}

	status := core.OrgStatusSuspended

	for _, m := range rows {
		u, err := core.FindOrgUser(tx, m.GetString("user"))
		if err != nil || core.SSOEmailDomain(u.Email()) != claim.GetString("domain") {
			continue
		}

		if m.GetString("role") == core.OrgRoleOwner && !hasOtherOwner(tx, m) {
			kept = m.Id

			continue
		}

		if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Status: &status}); err != nil {
			return 0, "", err
		}

		if err := setMemberSSO(tx, m, dbx.Params{"ssoLapsedDomain": claim.GetString("domain")}); err != nil {
			return 0, "", err
		}

		suspended++
	}

	return suspended, kept, nil
}

func hasOtherOwner(tx core.App, m *core.Record) bool {
	_, err := tx.FindFirstRecordByFilter(core.CollectionNameOrgMembers,
		"org={:o} && role='owner' && status='active' && id!={:id}", dbx.Params{"o": m.GetString("org"), "id": m.Id})

	return err == nil
}

// comeBack ends the suspension of an earlier lapse, at a sign-in through the
// organization's own connection. Verifying the domain is not enough: whoever
// had the mailbox during the lapse may have reset the password, and the provider
// vouches for the person now. Older sessions (and API keys) end with it.
//
// A membership whose status somebody changed since has lost its mark and stays
// as it is.
func comeBack(tx core.App, ctx context.Context, m, user *core.Record) error {
	if m.GetString("ssoLapsedDomain") == "" || m.GetString("status") != core.OrgStatusSuspended {
		return nil
	}

	org, err := tx.FindRecordById(core.CollectionNameOrgs, m.GetString("org"))
	if err != nil {
		return err
	}

	status := core.OrgStatusActive

	if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Status: &status}); err != nil {
		return err
	}

	m.Set("status", status)
	m.Set("ssoLapsedDomain", "")
	user.RefreshTokenKey()

	return tx.WithContext(ctx).Save(user)
}

// lastOwnerNotice: every active owner has an address at a lapsed domain of the
// connection, so the next owner of that domain could take the organization over.
func lastOwnerNotice(app core.App, c *Connection) []Notice {
	claims, err := app.FindRecordsByFilter(core.CollectionNameSSODomains,
		"org={:o} && connection={:c} && status='pending' && lapsedAt!=''", "domain", 0, 0, dbx.Params{"o": c.OrgId, "c": c.Id})
	if err != nil || len(claims) == 0 {
		return nil
	}

	lapsed := map[string]bool{}
	for _, d := range claims {
		lapsed[d.GetString("domain")] = true
	}

	owners, err := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"org={:o} && role='owner' && status='active'", "created", 0, 0, dbx.Params{"o": c.OrgId})
	if err != nil || len(owners) == 0 {
		return nil
	}

	names := []string{}

	for _, m := range owners {
		u, err := core.FindOrgUser(app, m.GetString("user"))
		if err != nil {
			continue
		}

		if !lapsed[core.SSOEmailDomain(u.Email())] {
			return nil
		}

		names = append(names, u.Email())
	}

	return []Notice{{"last_owner_lapsed_domain",
		"The only owners of this organization have an address at a domain that lapsed: " + strings.Join(names, ", ") +
			". Whoever owns that domain now can reset their password and take the organization over. Make somebody with an address at " +
			"another domain an owner as well, or change the address."}}
}

// checkEmailLink decides whether the existing account u may be linked to c
// because the provider asserted its address.
func checkEmailLink(tx core.App, c *Connection, id *Identity, u *core.Record) error {
	if !id.EmailVerified {
		return newErr(http.StatusForbidden, "email_unverified",
			"An account with this address exists, but the identity provider does not confirm the address.")
	}

	links, err := tx.FindAllExternalAuthsByRecord(u)
	if err != nil {
		return err
	}

	for _, l := range links {
		connection, ok := strings.CutPrefix(l.Provider(), ExternalAuthProvider(""))
		if ok && !ownConnection(tx, c, u, connection) {
			return newErr(http.StatusForbidden, "linked_elsewhere",
				"An account with this address exists and is linked to the single sign-on of another organization.")
		}
	}

	return nil
}

// ownConnection reports whether a connection that u is linked to belongs, or
// belonged, to the organization of c.
func ownConnection(tx core.App, c *Connection, u *core.Record, connection string) bool {
	if rec, err := tx.FindRecordById(core.CollectionNameSSOConnections, connection); err == nil {
		return rec.GetString("org") == c.OrgId
	}

	if org, err := tx.FindRecordById(core.CollectionNameOrgs, c.OrgId); err == nil &&
		slices.Contains(core.RetiredSSOConnections(org), connection) {
		return true
	}

	// Deleted by an earlier version, and the migration could not tell whose it
	// was: a single sign-on membership shows that this organization's
	// provider signed the person in before. No administrator can make one.
	m, err := core.FindOrgMember(tx, c.OrgId, u.Id)

	return err == nil && m.GetString("source") == core.OrgSourceSSO
}
