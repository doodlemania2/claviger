package apis_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/doodlemania2/claviger/apis"
	"github.com/doodlemania2/claviger/tests"
)

// TDP-1047 U7: guesses that arrive together are all counted. The route's own
// limiter (5 per code per 180 s) lets 5 of them through; each of those must
// have taken an attempt, so the code is spent when the burst is over. With a
// read-then-write counter the row kept a count of 1 and lived on.
func TestSMSOTPConcurrentWrongCodesSpendTheCode(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			env.verify(otpId, "99999x")
		}()
	}
	close(start)
	wg.Wait()

	if row, err := env.app.FindRecordById("_smsOtps", otpId); err == nil {
		t.Fatalf("the code survived a burst of wrong guesses with attempts = %d", row.GetInt("attempts"))
	}

	if status, _ := env.verify(otpId, code); status == http.StatusOK {
		t.Fatal("the right code was accepted after the burst")
	}
}

// A database error while counting is not "too many guesses": the code is not
// deleted, and the answer is the same generic refusal.
func TestSMSOTPAttemptCountingErrorKeepsTheCode(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)
	env.addBidder("+12125550123")

	_, body := env.request("+12125550123")
	otpId := body["otpId"].(string)
	_, code := env.waitText(1)

	release := tests.BlockWrites(t, env.app, "u7_block_otps", "_smsOtps", "UPDATE", "")
	status, _ := env.verify(otpId, code)
	release()

	if status != http.StatusBadRequest {
		t.Fatalf("during the database error: %d, want 400", status)
	}
	if _, err := env.app.FindRecordById("_smsOtps", otpId); err != nil {
		t.Fatal("a database error deleted the code")
	}

	// and the code still works once the database does
	if status, _ := env.verify(otpId, code); status != http.StatusOK {
		t.Fatalf("the code after the error: %d", status)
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
