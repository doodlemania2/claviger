package apis_test

import (
	"fmt"
	"net/http"
	"testing"
)

// L2: a request-chosen otpId must not allocate a long-lived rate limiter.
func TestSMSOTPUnknownIdsDoNotGrowTheLimiterStore(t *testing.T) {
	t.Parallel()

	env := newSMSEnv(t, false)

	length := func() int {
		v := env.app.Store().Get("__pbRateLimiters__")
		if v == nil {
			return 0
		}
		return v.(interface{ Length() int }).Length()
	}

	// warm up so any fixed limiters exist
	env.verify("warmup0000warmup", "000000")
	before := length()

	for i := 0; i < 50; i++ {
		if s, _ := env.verify(fmt.Sprintf("unknownotp%05d", i), "000000"); s != http.StatusBadRequest {
			t.Fatalf("unknown id: expected 400, got %d", s)
		}
	}

	if after := length(); after != before {
		t.Fatalf("the limiter store grew from %d to %d for 50 unknown otpIds", before, after)
	}

	// the per-code attempt limit still holds for a real otpId
	env.addBidder("+12125550123")
	s, body := env.request("+12125550123")
	if s != http.StatusOK {
		t.Fatalf("request: %d", s)
	}
	otpId, _ := body["otpId"].(string)
	got429 := false
	for i := 0; i < 8; i++ {
		if s, _ := env.verify(otpId, "000000"); s == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("repeated wrong codes for one otpId were never rate limited")
	}
}
