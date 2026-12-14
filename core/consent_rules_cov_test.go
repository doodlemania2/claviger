package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/types"
)

func TestUpgradeConsentOwnRules(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	names := []string{core.CollectionNameConsents, core.CollectionNameConsentEvents}

	// install the original text: a list rule that ignores the subject type, no view rule
	for _, n := range names {
		col, err := app.FindCollectionByNameOrId(n)
		if err != nil {
			t.Fatal(err)
		}

		col.ListRule = types.Pointer(`@request.auth.id != "" && subject = @request.auth.id`)
		col.ViewRule = nil

		if err := app.SaveNoValidate(col); err != nil {
			t.Fatal(err)
		}
	}

	n, err := core.UpgradeConsentOwnRules(app)
	if err != nil {
		t.Fatal(err)
	}

	if n != 4 {
		t.Fatalf("want 4 rules rewritten, got %d", n)
	}

	for _, name := range names {
		col, _ := app.FindCollectionByNameOrId(name)
		if col.ListRule == nil || *col.ListRule != core.ConsentOwnRule || col.ViewRule == nil || *col.ViewRule != core.ConsentOwnRule {
			t.Fatalf("%s rules not upgraded: %v %v", name, col.ListRule, col.ViewRule)
		}
	}

	// only the stale half is rewritten, and a second run changes nothing
	col, _ := app.FindCollectionByNameOrId(core.CollectionNameConsents)
	col.ViewRule = types.Pointer("")

	if err := app.SaveNoValidate(col); err != nil {
		t.Fatal(err)
	}

	if n, err := core.UpgradeConsentOwnRules(app); err != nil || n != 1 {
		t.Fatalf("want exactly the stale view rule rewritten, got %d %v", n, err)
	}

	if n, err := core.UpgradeConsentOwnRules(app); err != nil || n != 0 {
		t.Fatalf("not idempotent: %d %v", n, err)
	}
}

func TestUpgradeConsentOwnRulesWithoutCollections(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	// an install without the organizations model: the lookups fail
	if _, err := app.DB().NewQuery("UPDATE {{_collections}} SET [[name]] = [[name]] || '_gone' WHERE [[name]] IN ({:a}, {:b})").
		Bind(map[string]any{"a": core.CollectionNameConsents, "b": core.CollectionNameConsentEvents}).Execute(); err != nil {
		t.Fatal(err)
	}

	if err := app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	if n, err := core.UpgradeConsentOwnRules(app); err != nil || n != 0 {
		t.Fatalf("no consent collections must be a no-op, got %d %v", n, err)
	}
}
