package apis

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Per-account lockout of password sign-in (#139).
//
// Every failed auth-with-password spends one of MaxFailures from a fixed window
// keyed by (collection, submitted identity). Once they are spent the identity is
// refused (429, before the password is looked at) until the window ends, so the
// correct secret does not get through either. A success clears the count.
//
// The key does not depend on whether the account exists, so the answer never
// says which identities are registered. The counters are the persistent fixed
// window limiter (#91), so a restart does not hand back the budget. The tradeoff
// is the usual one: someone who knows an identity can lock it for one window;
// a successful password change clears it (bindAccountLockoutUnlock), and
// otherwise it ends with its window. It is off by default
// (Settings.AccountLockout).
type accountLockout struct {
	mu      sync.Mutex
	limiter *FixedWindowLimiter
	max     int
	window  int
	cleaned time.Time
}

const accountLockoutStoreKey = "__clvAccountLockout__"

func accountLockoutFor(app core.App) *accountLockout {
	cfg := app.Settings().AccountLockout
	if !cfg.Enabled() {
		return nil
	}

	// the callback does not touch the app store; the limiter below does, so it is built outside it
	al := app.Store().GetOrSet(accountLockoutStoreKey, func() any {
		return &accountLockout{cleaned: time.Now()}
	}).(*accountLockout)

	al.mu.Lock()
	defer al.mu.Unlock()
	// a changed setting starts a new budget (the old counters expire on their own)
	if al.limiter == nil || al.max != cfg.MaxFailures || al.window != cfg.Window() {
		al.max = cfg.MaxFailures
		al.window = cfg.Window()
		al.limiter = NewFixedWindowLimiter(app, "accountlockout:"+strconv.Itoa(al.max)+":"+strconv.Itoa(al.window), al.max, time.Duration(al.window)*time.Second)
	}
	if time.Since(al.cleaned) >= time.Minute {
		al.cleaned = time.Now()
		al.limiter.Clean()
	}

	return al
}

func accountLockoutKey(collection *core.Collection, identity string) string {
	sum := sha256.Sum256([]byte(collection.Id + "\x00" + strings.ToLower(strings.TrimSpace(identity))))
	return hex.EncodeToString(sum[:16])
}

// lockoutStripes serialise the check, the password verdict and the count of one
// identity (M8). Without them every request in a burst reads the counter before
// the first failure is written, so the budget is not a limit. Requests of
// different identities only share a stripe by hash collision, which costs a
// short wait, never a wrong answer; once the budget is spent the rest of a burst
// is refused at once, so the queue behind a stripe is at most MaxFailures long.
const lockoutStripeCount = 256

var lockoutStripes [lockoutStripeCount]sync.Mutex

// serialize locks the identity's stripe and returns its unlock.
func (al *accountLockout) serialize(key string) func() {
	var h uint32 = 2166136261 // FNV-1a
	for i := 0; i < len(key); i++ {
		h = (h ^ uint32(key[i])) * 16777619
	}
	m := &lockoutStripes[h%lockoutStripeCount]
	m.Lock()

	return m.Unlock
}

// check refuses a locked identity. It consumes nothing.
func (al *accountLockout) check(e *core.RequestEvent, key string) error {
	if blocked, wait := al.limiter.Blocked(key); blocked {
		secs := int(wait.Round(time.Second) / time.Second)
		if secs < 1 {
			secs = 1
		}
		e.Response.Header().Set("Retry-After", strconv.Itoa(secs))

		return e.TooManyRequestsError("Too many failed sign-in attempts. Try again later.", errors.New("account lockout"))
	}

	return nil
}

// failed spends one failure of the identity.
func (al *accountLockout) failed(key string) { al.limiter.Allow(key) }

// succeeded clears the identity's failures.
func (al *accountLockout) succeeded(key string) { al.limiter.Reset(key) }

// bindAccountLockoutUnlock clears the lockout of an account whose password was
// just changed, whoever changed it (the user, a superuser, a provisioning key,
// a password reset): the new secret is not what was being guessed, so the
// person it was set for can use it at once. Every identity of the record, before
// and after the change, is cleared, since the counters are keyed by what was
// typed. The counters shared by several replicas are not reset (see
// FixedWindowLimiter.Reset); they expire with their window.
func bindAccountLockoutUnlock(app core.App) {
	app.OnRecordAfterUpdateSuccess().Bind(&hook.Handler[*core.RecordEvent]{
		Id: "__clvAccountLockoutUnlock__",
		Func: func(e *core.RecordEvent) error {
			if err := e.Next(); err != nil {
				return err
			}

			col := e.Record.Collection()
			orig := e.Record.Original()
			if !col.IsAuth() || orig == nil ||
				orig.GetString(core.FieldNamePassword+":hash") == e.Record.GetString(core.FieldNamePassword+":hash") {
				return nil
			}

			lockout := accountLockoutFor(e.App)
			if lockout == nil {
				return nil
			}

			for _, field := range col.PasswordAuth.IdentityFields {
				for _, r := range []*core.Record{orig, e.Record} {
					if v := strings.TrimSpace(r.GetString(field)); v != "" {
						lockout.succeeded(accountLockoutKey(col, v))
					}
				}
			}

			return nil
		},
	})
}
