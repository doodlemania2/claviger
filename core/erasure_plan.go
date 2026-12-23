package core

import (
	"net/http"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: what follows a proof on the hosted page /account/delete
// (docs/specs/erasure-provider-proof.md, "What follows").

// ErasurePlan is what follows when a person confirms a deletion on the page.
type ErasurePlan struct {
	// Email is true when nothing happens until the emailed link is opened.
	Email bool

	// Days is the grace period after that, in which the person can cancel.
	Days int

	// CoolDown is true when the link is only needed because the person chose to
	// keep the account less than ErasureCoolDown ago.
	CoolDown bool
}

// check refuses a plan that needs the emailed link when there is no address.
func (p ErasurePlan) check(subject *Record) error {
	switch {
	case !p.Email || erasureUsableEmail(subject):
		return nil
	case p.CoolDown:
		return erasureErr(http.StatusConflict, ErasureCodeKeptRecently,
			"A deletion of this account was stopped less than a day ago. Try again tomorrow.")
	}

	return erasureErr(http.StatusConflict, ErasureCodeNoEmail,
		"There is no usable email address to send the confirmation to.")
}

// ErasureCoolDown is how long, after a deletion was stopped, the same kind of
// proof cannot start another waiting period without the emailed link.
const ErasureCoolDown = 24 * time.Hour

// HostedErasureWaits reports whether the accounts of the collection may be
// deleted after a waiting period, without the emailed link.
func HostedErasureWaits(app App, col *Collection) bool {
	return erasurePolicy(app, col).WaitDays > 0
}

// HostedErasurePlan decides what a proof is enough for. Without a strong proof
// a deletion always waits for the emailed link or for at least a day, whatever
// the settings say.
func HostedErasurePlan(app App, col *Collection, a ErasureAssurance) ErasurePlan {
	return hostedErasurePlan(erasurePolicy(app, col), ErasureGraceDays(app), a)
}

func hostedErasurePlan(p ErasurePolicy, instance int, a ErasureAssurance) ErasurePlan {
	days := instance
	if p.GraceDays != nil {
		days = min(max(*p.GraceDays, 0), ErasureMaxGraceDays)
	}

	known := a == ErasureAssuranceStrong || a == ErasureAssuranceKnown

	switch {
	case a == ErasureAssuranceStrong && p.SkipEmail:
		return ErasurePlan{Days: days}
	case known && p.WaitDays > 0:
		return ErasurePlan{Days: min(p.WaitDays, ErasureMaxGraceDays)}
	case known:
		return ErasurePlan{Email: true, Days: days}
	case a == ErasureAssuranceNewPasskey && p.WaitDays > 0:
		return ErasurePlan{Days: ErasureMaxGraceDays}
	}

	return ErasurePlan{Email: true, Days: max(days, instance, 1)}
}

// HostedErasurePlanFor is HostedErasurePlan for one person. When a deletion
// they proved the same way was stopped in the last day, a new one needs the
// emailed link: someone else who can sign in as them could otherwise lock the
// account again and again. It is never a refusal, and lasts a day.
func HostedErasurePlanFor(app App, subject *Record, proof, provider string, a ErasureAssurance) ErasurePlan {
	col := subject.Collection()

	plan := HostedErasurePlan(app, col, a)
	if plan.Email || plan.Days == 0 || !erasureStoppedLately(app, subject, proof, provider) {
		return plan
	}

	p := erasurePolicy(app, col)
	p.SkipEmail, p.WaitDays = false, 0

	plan = hostedErasurePlan(p, ErasureGraceDays(app), a)
	plan.CoolDown = true

	return plan
}

// erasureStoppedLately: a deletion with this kind of proof had locked the
// account, and was cancelled less than a day ago with a
// sign-in the account has had for a while.
func erasureStoppedLately(app App, subject *Record, proof, provider string) bool {
	reqs, err := app.FindRecordsByFilter(CollectionNameDataRequests,
		"type = {:type} && collectionRef = {:col} && recordRef = {:rec} && state = {:state} && cancelledAt > {:since} && graceUntil != ''",
		"", 0, 0, dbx.Params{
			"type": DataRequestTypeErase, "col": subject.Collection().Id, "rec": subject.Id,
			"state": DataRequestStateCancelled, "since": types.NowDateTime().Add(-ErasureCoolDown).String(),
		})
	if err != nil {
		app.Logger().Warn("Failed to look up the cancelled erasures of an account", "error", err.Error())

		return false // the owner must be able to go on
	}

	for _, r := range reqs {
		meta := erasureMeta(r)
		if meta[erasureKeptByNewSignIn] != nil {
			continue // perhaps not the owner's doing
		}

		was, _ := meta["provider"].(string)

		if meta["proof"] == proof && was == provider {
			return true
		}
	}

	return false
}

// ErasureUsableEmail reports whether the account has an address to write to.
func ErasureUsableEmail(r *Record) bool { return erasureUsableEmail(r) }

// ErasureCodeNotifier emails the code that proves a deletion on the hosted
// page. The mails package sets it.
var ErasureCodeNotifier func(app App, rec *Record, code string) error
