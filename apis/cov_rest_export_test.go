package apis

import (
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/replica"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Test seams for the TDP-1047 coverage tests (package apis_test cannot reach
// unexported helpers).

// SetSessionIdForTest records the session id the way token auth does.
func SetSessionIdForTest(e *core.RequestEvent, sid string) { e.Set(requestEventKeySessionId, sid) }

func SignInAgeForTest(e *core.RequestEvent) (time.Duration, bool) { return signInAge(e) }

func EnrolActiveTOTPForTest(e *core.RequestEvent, r *core.Record) (*core.TOTP, error) {
	return enrolActiveTOTP(e, r)
}

func CheckEnrolTOTPForTest(e *core.RequestEvent, r *core.Record, t *core.TOTP, code string) error {
	return checkEnrolTOTP(e, r, t, code)
}

func RequireResetSecondFactorForTest(e *core.RequestEvent, r *core.Record, code string) error {
	return requireResetSecondFactor(e, r, code)
}

func ReserveProofAttemptForTest(e *core.RequestEvent, flow string, r *core.Record) error {
	_, err := reserveProofAttempt(e, flow, r)

	return err
}

// AgeProofLimitsForTest makes the cleanup of the flow's limiters due.
func AgeProofLimitsForTest(app core.App, flow string) {
	pl := proofLimitsFor(app, flow)
	pl.mu.Lock()
	pl.cleaned = time.Now().Add(-2 * time.Minute)
	pl.mu.Unlock()
}

func ProofCleanedForTest(app core.App, flow string) time.Time {
	pl := proofLimitsFor(app, flow)
	pl.mu.Lock()
	defer pl.mu.Unlock()

	return pl.cleaned
}

func WebAuthnRegisteredResponseForTest(e *core.RequestEvent, r *core.Record, c *core.WebAuthnCredential) error {
	return webauthnRegisteredResponse(e, r, c)
}

func StoreWebAuthnSessionForTest(app core.App, recordId string) string {
	return storeWebAuthnSessionFor(app, &webauthn.SessionData{}, recordId, false, "")
}

func CountWebAuthnSessionsForTest(app core.App) int { return countWebAuthnSessions(app) }

const WebAuthnSessionMaxEntriesForTest = webauthnSessionMaxEntries

func HasWebAuthnSessionForTest(app core.App, token string) bool {
	return app.Store().Has(webauthnSessionPrefix + token)
}

// RateLimiterForTest drives one rate limiter, optionally shared through a bus.
type RateLimiterForTest struct{ rt *rateLimiter }

func NewRateLimiterForTest(app core.App, bus *replica.Bus, name string, max int, interval int64) *RateLimiterForTest {
	rt := newRateLimiter(max, interval, 1800)
	rt.name = name

	if bus != nil {
		rt.shared = &sharedRateLimits{app: app, bus: bus}
	}

	return &RateLimiterForTest{rt}
}

func (r *RateLimiterForTest) Allow(key string) bool { return r.rt.isAllowed(key) }
func (r *RateLimiterForTest) Refund(key string)     { r.rt.refund(key) }
