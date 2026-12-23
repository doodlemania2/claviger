package sso

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tools/types"
)

// A verified claim is looked up again every day. A record that is gone starts a
// grace period with warnings to the organization's owners and admins; only
// after that does the claim lapse (back to pending). Lapsing stops single
// sign-on for the domain, so it takes all of these:
//
//   - the grace period is over (DomainGraceEnv, 30 days by default),
//   - at least domainMinMissing checks in a row got an ANSWER without the
//     record; a DNS failure is no answer and changes nothing,
//   - at least domainMinWarnings warnings went out to somebody. While the
//     server cannot send mail, a claim never lapses.
const (
	// DomainGraceEnv is the grace period in days. 0 turns lapsing off (the
	// warnings stay); 1 to 6 count as 7.
	DomainGraceEnv = "CLAVIGER_SSO_DOMAIN_GRACE_DAYS"

	domainGraceDays    = 30
	domainMinGraceDays = 7
	domainMinMissing   = 5
	domainMinWarnings  = 2
	domainWarnEvery    = 7 * 24 * time.Hour
	domainFinalWarning = 2 * 24 * time.Hour
	// the first warning waits for the second daily check: one bad answer from
	// a DNS server should not send mail
	domainWarnAfter = 2

	DomainRecheckCronID   = "__clavigerSSODomainRecheck__"
	DomainRecheckCronExpr = "41 4 * * *"
)

type txtAnswer int

const (
	txtUnknown txtAnswer = iota // no usable answer
	txtFound
	txtMissing // both names answered, without the record
)

// lookupClaim asks for the claim's TXT record at both names.
func lookupClaim(ctx context.Context, domain, token string) txtAnswer {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	answer := txtMissing

	for _, name := range []string{domain, ChallengeLabel + domain} {
		values, err := resolver().LookupTXT(ctx, name)
		if err != nil {
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				answer = txtUnknown
			}

			continue
		}

		if DomainMatches(values, token) {
			return txtFound
		}
	}

	return answer
}

// domainGrace returns the grace period, 0 when claims never lapse.
func domainGrace() time.Duration {
	days := domainGraceDays

	if v := strings.TrimSpace(os.Getenv(DomainGraceEnv)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			days = n
		}
	}

	if days > 0 {
		days = max(days, domainMinGraceDays)
	}

	return time.Duration(days) * 24 * time.Hour
}

// DomainLapsesAt is when a claim whose record is missing lapses at the
// earliest; zero when it is not missing or never lapses.
func DomainLapsesAt(rec *core.Record) time.Time {
	since := rec.GetDateTime("missingSince")
	if since.IsZero() || domainGrace() == 0 {
		return time.Time{}
	}

	return since.Time().Add(domainGrace())
}

// RecheckDomains looks every verified claim up again. It is the daily job.
func RecheckDomains(app core.App, ctx context.Context, now time.Time) error {
	recs, err := app.FindRecordsByFilter(core.CollectionNameSSODomains, "status='verified'", "created", 0, 0)
	if err != nil {
		return err
	}

	var errs []error

	for _, rec := range recs {
		if _, err := recheckDomain(app, ctx, rec.Id, now); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// recheckDomain looks one verified claim up and returns its new state.
func recheckDomain(app core.App, ctx context.Context, id string, now time.Time) (*core.Record, error) {
	rec, err := app.FindRecordById(core.CollectionNameSSODomains, id)
	if err != nil {
		return nil, err
	}

	answer := lookupClaim(ctx, rec.GetString("domain"), rec.GetString("token"))
	if answer == txtUnknown {
		app.Logger().Info("The TXT record of a verified domain could not be looked up; nothing changes", "domain", rec.GetString("domain"))

		return rec, nil
	}

	rec, err = updateClaim(app, ctx, id, func(r *core.Record) string { return recordAnswer(r, answer, now) })
	if err != nil || answer == txtFound || rec.GetString("status") != core.SSODomainVerified {
		return rec, err
	}

	if lapseDue(rec, now) {
		return lapseDomain(app, ctx, rec, now)
	}

	if warningDue(rec, now) {
		return warnDomain(app, ctx, rec, now)
	}

	return rec, nil
}

// recordAnswer writes a definitive answer into the claim and returns what to audit.
func recordAnswer(r *core.Record, answer txtAnswer, now time.Time) string {
	wasMissing := !r.GetDateTime("missingSince").IsZero()

	r.Set("lastCheckedAt", dateOf(now))

	if answer == txtFound {
		clearMissing(r)

		if wasMissing {
			return core.AuditActionSSODomainRestored
		}

		return ""
	}

	r.Set("missingChecks", r.GetInt("missingChecks")+1)

	if wasMissing {
		return ""
	}

	r.Set("missingSince", dateOf(now))

	return core.AuditActionSSODomainMissing
}

// updateClaim changes a claim that is still there and still verified, and
// audits the action that change returns ("" for none).
func updateClaim(app core.App, ctx context.Context, id string, change func(r *core.Record) string) (*core.Record, error) {
	var out *core.Record

	err := app.RunInTransaction(func(tx core.App) error {
		r, err := tx.FindRecordById(core.CollectionNameSSODomains, id)
		if err != nil {
			return err
		}

		out = r

		if r.GetString("status") != core.SSODomainVerified {
			return nil // changed while the DNS was asked
		}

		action := change(r)

		if err := tx.WithContext(ctx).Save(r); err != nil || action == "" {
			return err
		}

		return core.WriteSSOAudit(tx, ctx, action, core.CollectionNameSSODomains, r.Id, map[string]any{
			"orgId": r.GetString("org"), "domain": r.GetString("domain"), "connection": r.GetString("connection"),
		})
	})

	return out, err
}

func dateOf(t time.Time) types.DateTime {
	d, _ := types.ParseDateTime(t)

	return d
}

func clearMissing(r *core.Record) {
	for _, f := range []string{"missingSince", "warnedAt", "lapsedAt"} {
		r.Set(f, types.DateTime{})
	}

	r.Set("missingChecks", 0)
	r.Set("warnings", 0)
}

func lapseDue(r *core.Record, now time.Time) bool {
	at := DomainLapsesAt(r)

	return !at.IsZero() && !now.Before(at) &&
		r.GetInt("missingChecks") >= domainMinMissing && r.GetInt("warnings") >= domainMinWarnings &&
		now.Sub(r.GetDateTime("warnedAt").Time()) >= domainFinalWarning/2
}

func warningDue(r *core.Record, now time.Time) bool {
	if r.GetInt("missingChecks") < domainWarnAfter {
		return false
	}

	last := r.GetDateTime("warnedAt")
	if last.IsZero() || now.Sub(last.Time()) >= domainWarnEvery {
		return true
	}

	// one more shortly before the end
	at := DomainLapsesAt(r)

	return !at.IsZero() && !now.Before(at.Add(-domainFinalWarning)) && last.Time().Before(at.Add(-domainFinalWarning))
}

func warnDomain(app core.App, ctx context.Context, rec *core.Record, now time.Time) (*core.Record, error) {
	if sent := mailDomainNotice(app, rec, false, now); sent == 0 {
		return rec, nil
	}

	return updateClaim(app, ctx, rec.Id, func(r *core.Record) string {
		r.Set("warnings", r.GetInt("warnings")+1)
		r.Set("warnedAt", dateOf(now))

		return core.AuditActionSSODomainWarned
	})
}

func lapseDomain(app core.App, ctx context.Context, rec *core.Record, now time.Time) (*core.Record, error) {
	rec, err := updateClaim(app, ctx, rec.Id, func(r *core.Record) string {
		clearMissing(r)
		r.Set("status", core.SSODomainPending)
		r.Set("lapsedAt", dateOf(now))

		return core.AuditActionSSODomainLapsed
	})
	if err != nil {
		return rec, err
	}

	app.Logger().Warn("A domain claim lapsed: its TXT record stayed away for the whole grace period", "domain", rec.GetString("domain"))
	mailDomainNotice(app, rec, true, now)

	return rec, nil
}

// mailDomainNotice tells the organization's owners and admins (the superusers
// when it has none with an address), and returns how many mails went out.
func mailDomainNotice(app core.App, rec *core.Record, lapsed bool, now time.Time) int {
	org, err := app.FindRecordById(core.CollectionNameOrgs, rec.GetString("org"))
	if err != nil {
		return 0
	}

	sent, err := mails.SendSSODomainNotice(app, &mails.SSODomainNotice{
		Org: org, Recipients: domainNoticeRecipients(app, org), Lapsed: lapsed,
		Domain: rec.GetString("domain"), TXTValue: VerificationValue(rec.GetString("token")), LapsesAt: laterOf(DomainLapsesAt(rec), now),
	})
	if err != nil || sent == 0 {
		app.Logger().Warn("The warning about a missing domain record did not reach everybody; a claim does not lapse without warnings",
			"domain", rec.GetString("domain"), "sent", sent, "error", err)
	}

	return sent
}

// laterOf keeps a date in a mail from lying in the past (late warnings after a
// mail outage); zero stays zero.
func laterOf(at, now time.Time) time.Time {
	if at.IsZero() || at.After(now) {
		return at
	}

	return now.Add(domainFinalWarning)
}

func domainNoticeRecipients(app core.App, org *core.Record) []*core.Record {
	var to []*core.Record

	if col, err := core.OrgUserCollection(app); err == nil {
		members, _ := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
			"org={:o} && (role='owner' || role='admin') && status='active'", "created", 0, 0, dbx.Params{"o": org.Id})

		for _, m := range members {
			if u, err := app.FindRecordById(col, m.GetString("user")); err == nil && core.UsableEmail(u) {
				to = append(to, u)
			}
		}
	}

	if len(to) == 0 {
		to, _ = app.FindAllRecords(core.CollectionNameSuperusers)
	}

	return to
}
