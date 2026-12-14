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
// Every auth-with-password reserves one of MaxFailures from a fixed window keyed
// by (collection, submitted identity) before the password is looked at, and a
// success gives its slot back; so a failure is what spends one. Once they are
// spent the identity is refused (429, before the password is looked at) until
// the window ends, so the correct secret does not get through either. A success
// clears the count.
//
// The key does not depend on whether the account exists, so the answer never
// says which identities are registered. The counters are the persistent fixed
// window limiter (#91), so a restart does not hand back the budget. The tradeoff
// is the usual one: someone who knows an identity can lock it for one window;
// a successful password change clears it (bindAccountLockoutUnlock), and
// otherwise it ends with its window. It is off by default
// (Settings.AccountLockout).
type accountLockout struct {
	mu      sync.Mutex // guards the fields below, never held across a password check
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

// reserve takes one of the identity's attempts BEFORE the password is looked at
// (M8). The slot is taken atomically by the limiter, so however many requests
// arrive at once at most MaxFailures of them get a password verdict per window,
// and nothing is held while the hash runs: a slow sign-in of one identity never
// delays another's. When the budget is spent the request is refused (429)
// before the password is checked, so the correct secret does not get through
// either. The caller gives the slot back with release when the attempt was not
// a wrong password, or with succeeded when it was the right one.
func (al *accountLockout) reserve(e *core.RequestEvent, key string) error {
	if ok, wait := al.limiter.Allow(key); !ok {
		secs := int(wait.Round(time.Second) / time.Second)
		if secs < 1 {
			secs = 1
		}
		e.Response.Header().Set("Retry-After", strconv.Itoa(secs))

		return e.TooManyRequestsError("Too many failed sign-in attempts. Try again later.", errors.New("account lockout"))
	}

	return nil
}

// release gives a reserved slot back (the attempt ended without a verdict on
// the password, e.g. an internal error).
func (al *accountLockout) release(key string) { al.limiter.Refund(key) }

// succeeded gives the slot of a right password back and clears the identity's
// earlier failures. The counters shared by several replicas get the slot back
// but are not cleared (see FixedWindowLimiter.Reset): they expire with their
// window, so honest sign-ins never spend the shared budget.
func (al *accountLockout) succeeded(key string) {
	al.limiter.Refund(key)
	al.limiter.Reset(key)
}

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
