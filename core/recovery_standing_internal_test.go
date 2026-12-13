package core

import (
	"testing"
	"time"

	"github.com/doodlemania2/claviger/tools/types"
)

func standingRecord(created, activeSince time.Duration, source string) *Record {
	col := NewBaseCollection("standing")
	col.Fields.Add(&DateField{Name: "created"}, &DateField{Name: "activeSince"},
		&TextField{Name: "source"}, &BoolField{Name: "scimCreated"})

	r := NewRecord(col)
	r.Set("source", source)
	r.Set("created", types.NowDateTime().Add(created))

	if activeSince != 0 {
		r.Set("activeSince", types.NowDateTime().Add(activeSince))
	}

	return r
}

// Security review 2 (H1): both the target rule and the confirmer rule count
// the delay from the later of created and activeSince.
func TestMembershipStandingRunsFromActivation(t *testing.T) {
	t.Parallel()

	aged := -(RecoveryManualMembershipMinAge + time.Hour)

	for _, tc := range []struct {
		name                    string
		created, activeSince    time.Duration
		wantTarget, wantConfirm bool
	}{
		{"aged, never reactivated", aged, 0, false, false},
		{"aged, activated now", aged, -time.Minute, true, true},
		{"aged, activated long ago", aged, aged, false, false},
	} {
		m := standingRecord(tc.created, tc.activeSince, OrgSourceManual)

		if got := recentManualMembership(m); got != tc.wantTarget {
			t.Errorf("%s: target rule got %v", tc.name, got)
		}

		if got := recentMembership(m); got != tc.wantConfirm {
			t.Errorf("%s: confirmer rule got %v", tc.name, got)
		}
	}
}
