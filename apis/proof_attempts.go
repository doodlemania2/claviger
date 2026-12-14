package apis

import (
	"errors"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
)

// Wrong-guess budgets of the proofs that guard a credential change: the TOTP
// or backup code of a passkey reset, and the password and TOTP code of a
// passkey enrolment. They are keyed by the ACCOUNT (the record id), not by the
// client address (checkRateLimit's key), because an attacker with many
// addresses would otherwise get a budget per address against a 6-digit code.
// A second budget per client address, across accounts, stops one address
// spraying many accounts. It is a flood guard, not the guess limit: every
// account behind one shared address (a NAT) draws on it, so it is generous.
//
// A slot is reserved before the value is checked, so a burst cannot overshoot,
// and given back when the value was right: honest use spends nothing. An empty
// or missing value never reaches here (the caller answers "required").
const (
	proofWrongPerAccount = 5
	proofWrongPerAddress = 100
	proofWindow          = 180 * time.Second

	proofStoreKeyPrefix = "__clvProofAttempts__"
)

type proofLimits struct {
	mu        sync.Mutex
	cleaned   time.Time
	perRecord *FixedWindowLimiter
	perIP     *FixedWindowLimiter
}

func proofLimitsFor(app core.App, flow string) *proofLimits {
	// the callback must not touch the app store (the limiters do), so they are built below
	pl := app.Store().GetOrSet(proofStoreKeyPrefix+flow, func() any {
		return &proofLimits{cleaned: time.Now()}
	}).(*proofLimits)

	pl.mu.Lock()
	defer pl.mu.Unlock()

	if pl.perRecord == nil {
		pl.perRecord = NewFixedWindowLimiter(app, "proof:totp:password:"+flow+":account", proofWrongPerAccount, proofWindow)
		pl.perIP = NewFixedWindowLimiter(app, "proof:totp:password:"+flow+":address", proofWrongPerAddress, proofWindow)
	}

	if time.Since(pl.cleaned) >= time.Minute {
		pl.cleaned = time.Now()
		pl.perRecord.Clean()
		pl.perIP.Clean()
	}

	return pl
}

// proofAttempt is one reserved wrong-guess slot.
type proofAttempt struct {
	pl     *proofLimits
	record string
	ip     string
}

// reserveProofAttempt takes a wrong-guess slot of the account and of the
// client address for the flow, or answers 429. Call it with a non-empty value,
// before checking it, and call right() when the value was right.
func reserveProofAttempt(e *core.RequestEvent, flow string, record *core.Record) (*proofAttempt, error) {
	pl := proofLimitsFor(e.App, flow)
	a := &proofAttempt{pl: pl, record: record.Id, ip: e.RealIP()}

	if ok, _ := pl.perRecord.Allow(a.record); !ok {
		return nil, e.TooManyRequestsError("Too many attempts, please try again later.", errors.New("proof attempts spent for the account"))
	}

	if a.ip != "" {
		if ok, _ := pl.perIP.Allow(a.ip); !ok {
			pl.perRecord.Refund(a.record)

			return nil, e.TooManyRequestsError("Too many attempts, please try again later.", errors.New("proof attempts spent for the address"))
		}
	}

	return a, nil
}

// right gives the slot back: the value was correct.
func (a *proofAttempt) right() {
	a.pl.perRecord.Refund(a.record)

	if a.ip != "" {
		a.pl.perIP.Refund(a.ip)
	}
}
