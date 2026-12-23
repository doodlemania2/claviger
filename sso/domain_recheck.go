package sso

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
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

	domainLookupTimeout = 10 * time.Second // both names together
	domainWorkers       = 8
	domainJobTime       = 30 * time.Minute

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
	ctx, cancel := context.WithTimeout(ctx, domainLookupTimeout)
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
//
// One DNS server that does not answer takes up to domainLookupTimeout for each
// claim, so domainWorkers run side by side, and the organizations take turns:
// one with many dead domains holds up only itself. After domainJobTime no new
// claim is started; the ones that were left out are the first of the next day,
// and a claim that was not looked up does not change.
func RecheckDomains(app core.App, ctx context.Context, now time.Time) error {
	recs, err := app.FindRecordsByFilter(core.CollectionNameSSODomains, "status='verified'", "lastCheckedAt", 0, 0)
	if err != nil {
		return err
	}

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		errs  []error
		slots = make(chan struct{}, domainWorkers)
		start = time.Now()
	)

	for _, rec := range inTurns(recs) {
		slots <- struct{}{}

		if time.Since(start) > domainJobTime {
			mu.Lock()
			errs = append(errs, errors.New("the daily check of the domains took too long; the rest is checked tomorrow"))
			mu.Unlock()

			break
		}

		wg.Go(func() {
			defer func() { <-slots }()

			if _, err := recheckDomain(app, ctx, rec.Id, now); err != nil {
				mu.Lock()
				defer mu.Unlock()

				errs = append(errs, err)
			}
		})
	}

	wg.Wait()

	return errors.Join(errs...)
}

// inTurns orders claims so that every organization has its first one before any
// has its second.
func inTurns(recs []*core.Record) []*core.Record {
	seen := map[string]int{}
	turn := map[string]int{}

	for _, r := range recs {
		turn[r.Id] = seen[r.GetString("org")]
		seen[r.GetString("org")]++
	}

	slices.SortStableFunc(recs, func(a, b *core.Record) int { return turn[a.Id] - turn[b.Id] })

	return recs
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

	found := lastFound(r)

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
	r.Set("lastFoundAt", found)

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

func clearMissing(r *core.Record) {
	for _, f := range []string{"missingSince", "lastFoundAt", "warnedAt", "lapsedAt"} {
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
	if sent := mailDomainNotice(app, rec, domainNoticeRecipients(app, rec), false, now); sent == 0 {
		return rec, nil
	}

	return updateClaim(app, ctx, rec.Id, func(r *core.Record) string {
		r.Set("warnings", r.GetInt("warnings")+1)
		r.Set("warnedAt", dateOf(now))

		return core.AuditActionSSODomainWarned
	})
}

// mailDomainNotice returns how many mails went out.
func mailDomainNotice(app core.App, rec *core.Record, to []*core.Record, lapsed bool, now time.Time) int {
	org, err := app.FindRecordById(core.CollectionNameOrgs, rec.GetString("org"))
	if err != nil {
		return 0
	}

	sent, err := mails.SendSSODomainNotice(app, &mails.SSODomainNotice{
		Org: org, Recipients: to, Lapsed: lapsed,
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

// domainNoticeRecipients are the organization's owners and admins, and the
// superusers too when none of those has an address outside the domain.
func domainNoticeRecipients(app core.App, claim *core.Record) []*core.Record {
	var to []*core.Record

	domain := claim.GetString("domain")

	if col, err := core.OrgUserCollection(app); err == nil {
		members, _ := app.FindRecordsByFilter(core.CollectionNameOrgMembers,
			"org={:o} && (role='owner' || role='admin') && status='active'", "created", 0, 0, dbx.Params{"o": claim.GetString("org")})

		for _, m := range members {
			if u, err := app.FindRecordById(col, m.GetString("user")); err == nil && core.UsableEmail(u) {
				to = append(to, u)
			}
		}
	}

	// The mail of a domain that is gone may reach nobody, or its next owner:
	// then somebody outside the domain has to know as well.
	outside := slices.ContainsFunc(to, func(u *core.Record) bool { return core.SSOEmailDomain(u.Email()) != domain })
	if !outside {
		supers, _ := app.FindAllRecords(core.CollectionNameSuperusers)
		to = append(to, supers...)
	}

	return to
}
