package apis_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// TDP-1047 U7: "five wrong codes end the code" must hold when the guesses
// arrive at the same time, not only one after the other.
func TestSMSOTPConcurrentWrongCodesStillEndTheCode(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	const guesses = 40

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < guesses; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			env.verify(otpId, "99999x")
		}()
	}
	close(start)
	wg.Wait()

	if status, _ := env.verify(otpId, code); status == http.StatusOK {
		t.Fatalf("the right code was accepted after %d concurrent wrong guesses", guesses)
	}
}

// The count of a code is exact under concurrency: of N guesses that arrive
// together exactly smsOTPMaxAttempts (5) get evaluated. The HTTP route is also
// capped by an always-on per-code limiter; this test goes below it.
func TestSMSOTPAttemptClaimIsAtomic(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	otpId := body["otpId"].(string)
	env.waitText(1)

	var (
		wg      sync.WaitGroup
		claimed atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if apis.ClaimSMSOTPAttempt(env.app, otpId) {
				claimed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := claimed.Load(); got != 5 {
		t.Fatalf("%d of 60 concurrent guesses were evaluated, want exactly 5", got)
	}
}
