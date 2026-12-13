package apis_test

import (
	"testing"

	"github.com/doodlemania2/claviger/apis"
)

// Security review 2: the per-address wrong-guess budget is a flood guard shared
// by every account behind one address (a NAT), so it is generous: 100 per window.
func TestProofAddressBudgetIsAFloodGuard(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	for i := 1; i <= 100; i++ {
		if !apis.ProofAddressAllowForTest(env.app, "pkenrol", "203.0.113.9") {
			t.Fatalf("wrong guess %d from one address was refused; the cap is 100", i)
		}
	}

	if apis.ProofAddressAllowForTest(env.app, "pkenrol", "203.0.113.9") {
		t.Fatal("the 101st wrong guess from one address must be refused")
	}
}
