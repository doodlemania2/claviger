package apis_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/types"
)

// Security audit M1: the stored write rules of the pickup list judge the admin
// clause against the household's org, and the upgrade rewrites the legacy text
// (and only that).
func TestPickupAuthRulesUseTheHouseholdOrgAndUpgrade(t *testing.T) {
	app := ckFactory(t)
	defer app.Cleanup()

	col, err := app.FindCollectionByNameOrId(core.PickupAuthCollection)
	orgMust(t, err)

	for name, r := range map[string]*string{"create": col.CreateRule, "update": col.UpdateRule, "delete": col.DeleteRule} {
		if r == nil || !strings.Contains(*r, "household.org._orgMembers_via_org") || strings.Contains(*r, " org._orgMembers_via_org") {
			t.Fatalf("%s rule does not judge the household's org: %v", name, r)
		}
	}

	// an install from before: the admin clause reads the row's own org
	legacy := strings.ReplaceAll(*col.CreateRule, "household.org", "org")
	hand := "@request.auth.id != \"\" && 1 = 1"

	col.CreateRule, col.UpdateRule, col.DeleteRule = types.Pointer(legacy), types.Pointer(legacy), types.Pointer(hand)
	orgMust(t, app.SaveNoValidate(col))

	n, err := core.UpgradePickupAuthRules(app)
	orgMust(t, err)

	if n != 2 {
		t.Fatalf("expected two rules rewritten, got %d", n)
	}

	col, err = app.FindCollectionByNameOrId(core.PickupAuthCollection)
	orgMust(t, err)

	if !strings.Contains(*col.CreateRule, "household.org._orgMembers_via_org") || !strings.Contains(*col.UpdateRule, "household.org._orgMembers_via_org") {
		t.Fatal("the legacy rules were not upgraded")
	}

	if *col.DeleteRule != hand {
		t.Fatal("a hand-edited rule must be left alone")
	}
}
