package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

func phoneUsers(t *testing.T, app core.App, required bool, index string) *core.Record {
	t.Helper()

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	if index == "" { // several accounts without a number would break the index
		others, err := app.FindAllRecords(users)
		if err != nil {
			t.Fatal(err)
		}

		for _, r := range others {
			if err := app.Delete(r); err != nil {
				t.Fatal(err)
			}
		}
	}

	users.Fields.Add(&core.TextField{Name: "phone", Max: 20, Required: required}, &core.BoolField{Name: "phoneVerified"})
	users.AddIndex("idx_users_phone", true, "phone", index)
	users.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}

	if err := app.Save(users); err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	u.SetEmail("phone@example.org")
	u.SetPassword("password123")
	u.Set("phone", "+12125550188")
	u.Set("phoneVerified", true)

	if err := app.Save(u); err != nil {
		t.Fatal(err)
	}

	return u
}

// The address was proved by its owner: the number somebody set before goes,
// unless the collection cannot hold an account without one.
func TestClearSquatterPhoneFollowsWhetherTheNumberMayBeEmpty(t *testing.T) {
	for name, tc := range map[string]struct {
		required bool
		index    string
		kept     bool
	}{
		"empty numbers are allowed":               {index: "phone != ''"},
		"a unique index that counts empty values": {index: "", kept: true},
		"a required number":                       {required: true, index: "phone != ''", kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			app, err := tests.NewTestApp()
			if err != nil {
				t.Fatal(err)
			}
			defer app.Cleanup()

			u := phoneUsers(t, app, tc.required, tc.index)
			core.ClearSquatterPhone(app, u)

			if got := u.GetString("phone") != ""; got != tc.kept {
				t.Errorf("number kept: %v, want %v", got, tc.kept)
			}
			if u.GetBool("phoneVerified") != tc.kept {
				t.Errorf("verified flag: %v", u.GetBool("phoneVerified"))
			}
		})
	}
}

// A proof made against a stale copy of the account changes nothing.
func TestReleaseClaimedPhoneOfAChangedAccountIsRefused(t *testing.T) {
	for name, change := range map[string]func(u *core.Record){
		"the number changed":                 func(u *core.Record) { u.Set("phone", "+12125550199") },
		"the address was verified meanwhile": func(u *core.Record) { u.SetVerified(true) },
	} {
		t.Run(name, func(t *testing.T) {
			app, err := tests.NewTestApp()
			if err != nil {
				t.Fatal(err)
			}
			defer app.Cleanup()

			stale := phoneUsers(t, app, false, "phone != ''")

			current, err := app.FindRecordById("users", stale.Id)
			if err != nil {
				t.Fatal(err)
			}
			change(current)
			if err := app.Save(current); err != nil {
				t.Fatal(err)
			}

			released, err := core.ReleaseClaimedPhone(app, stale)
			if released || err == nil {
				t.Fatalf("released %v, %v", released, err)
			}

			after, _ := app.FindRecordById("users", stale.Id)
			if after.GetString("phone") != current.GetString("phone") {
				t.Errorf("number %q", after.GetString("phone"))
			}
		})
	}
}
