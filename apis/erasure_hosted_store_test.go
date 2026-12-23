package apis

import (
	"fmt"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
)

func hostedErasureFull(t *testing.T, one func(i int) *hostedErasure) *hostedErasureStore {
	t.Helper()

	s := &hostedErasureStore{attempts: map[string]*hostedErasure{}, byStatus: map[string]string{}}

	for i := range hostedErasureMax {
		a := one(i)
		a.ref, a.statusToken = fmt.Sprintf("r%d", i), fmt.Sprintf("s%d", i)
		s.attempts[a.ref] = a
		s.byStatus[oauth2SameWindowHash(a.statusToken)] = a.ref
	}

	return s
}

func TestHostedErasureEndedAttemptsBlockNobody(t *testing.T) {
	t.Parallel()

	now := time.Now()
	s := hostedErasureFull(t, func(i int) *hostedErasure {
		switch i {
		case 0:
			return &hostedErasure{status: hostedErasureWaiting, expires: now.Add(time.Minute)}
		case 1:
			return &hostedErasure{status: hostedErasureConfirming, expires: now.Add(-time.Minute)}
		case 2:
			return &hostedErasure{status: core.ErasureStatusCancelled, expires: now.Add(-time.Hour)}
		}

		return &hostedErasure{status: core.ErasureStatusCancelled, expires: now}
	})

	if !s.put(&hostedErasure{ref: "new", statusToken: "new", status: hostedErasureWaiting, expires: now.Add(time.Minute)}) {
		t.Fatal("ended attempts keep a new one out")
	}

	if s.attempts["r0"] == nil || s.attempts["r1"] == nil || s.attempts["new"] == nil {
		t.Fatal("an attempt under way was thrown out")
	}

	if s.attempts["r2"] != nil || len(s.attempts) != hostedErasureMax || len(s.byStatus) != hostedErasureMax {
		t.Fatalf("not the oldest ended one made room: %d attempts, %d tokens", len(s.attempts), len(s.byStatus))
	}
}

func TestHostedErasureLiveAttemptsAreNotThrownOut(t *testing.T) {
	t.Parallel()

	expires := time.Now().Add(time.Minute)
	s := hostedErasureFull(t, func(int) *hostedErasure {
		return &hostedErasure{status: hostedErasureWaiting, expires: expires}
	})

	if s.put(&hostedErasure{ref: "new", statusToken: "new", status: hostedErasureWaiting, expires: expires}) {
		t.Fatal("the store grew past its limit")
	}
}

func TestHostedErasureProofAge(t *testing.T) {
	t.Parallel()

	for age, want := range map[time.Duration]bool{
		0: true, hostedErasureProofAge - time.Second: true, hostedErasureProofAge: false, time.Hour: false,
	} {
		if p := (&hostedErasureProof{at: time.Now().Add(-age)}); p.fresh() != want {
			t.Errorf("a proof of %s: fresh is %v", age, !want)
		}
	}
}
