package core

import (
	"testing"
	"time"
)

// The source rules of the recovery delay (TDP-1047).
func TestRecentMembershipBySource(t *testing.T) {
	t.Parallel()

	fresh := -time.Hour
	aged := -(RecoveryManualMembershipMinAge + time.Hour)

	for _, tc := range []struct {
		name        string
		created     time.Duration
		source      string
		scimCreated bool
		wantImposed bool
		wantRecent  bool
	}{
		{"fresh manual", fresh, OrgSourceManual, false, true, true},
		{"fresh scim link", fresh, OrgSourceSCIM, false, true, true},
		{"fresh scim-created account", fresh, OrgSourceSCIM, true, false, true},
		{"fresh invitation-like source", fresh, "invitation", false, false, true},
		{"fresh row with no source", fresh, "", false, false, false},
		{"aged scim link", aged, OrgSourceSCIM, false, false, false},
	} {
		m := standingRecord(tc.created, 0, tc.source)
		m.Set("scimCreated", tc.scimCreated)

		if got := recentManualMembership(m); got != tc.wantImposed {
			t.Errorf("%s: imposed got %v, want %v", tc.name, got, tc.wantImposed)
		}

		if got := recentMembership(m); got != tc.wantRecent {
			t.Errorf("%s: recent got %v, want %v", tc.name, got, tc.wantRecent)
		}
	}

	if recentManualMembership(nil) || recentMembership(nil) {
		t.Error("a missing membership is never recent")
	}
}
