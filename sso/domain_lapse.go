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
//     of the domain (_orgMembers.ssoLapsedDomain says which). They come back when
//     the organization verifies the domain again. The last active owner is never
//     suspended.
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

// restoreLapsed ends the suspensions of an earlier lapse. A membership whose
// status somebody changed since has lost its mark and stays as it is.
func restoreLapsed(tx core.App, ctx context.Context, claim *core.Record) error {
	org, err := tx.FindRecordById(core.CollectionNameOrgs, claim.GetString("org"))
	if err != nil {
		return err
	}

	rows, err := tx.FindRecordsByFilter(core.CollectionNameOrgMembers,
		"org={:o} && ssoLapsedDomain={:d} && status='suspended'", "created", 0, 0,
		dbx.Params{"o": org.Id, "d": claim.GetString("domain")})
	if err != nil {
		return err
	}

	status := core.OrgStatusActive

	for _, m := range rows {
		if _, err := core.UpdateOrgMember(tx, ctx, &core.OrgActor{System: true}, org, m, core.OrgMemberPatch{Status: &status}); err != nil {
			return err
		}
	}

	return nil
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
		if ok && linkOrg(tx, u, connection) != c.OrgId {
			return newErr(http.StatusForbidden, "linked_elsewhere",
				"An account with this address exists and is linked to the single sign-on of another organization.")
		}
	}

	return nil
}

// linkOrg is the organization of a connection the account is linked to. For a
// deleted connection the audit entry of the link answers; "" when nothing does.
func linkOrg(tx core.App, u *core.Record, connection string) string {
	if rec, err := tx.FindRecordById(core.CollectionNameSSOConnections, connection); err == nil {
		return rec.GetString("org")
	}

	rows, _ := tx.FindRecordsByFilter(core.CollectionNameAuditLog,
		"targetId={:u} && (action={:link} || action={:jit})", "-created", 0, 0,
		dbx.Params{"u": u.Id, "link": core.AuditActionSSOLink, "jit": core.AuditActionSSOJIT})

	i := slices.IndexFunc(rows, func(r *core.Record) bool { return auditMeta(r)["connection"] == connection })
	if i < 0 {
		return ""
	}

	org, _ := auditMeta(rows[i])["orgId"].(string)

	return org
}

func auditMeta(r *core.Record) map[string]any {
	meta := map[string]any{}
	_ = r.UnmarshalJSONField("meta", &meta)

	return meta
}
