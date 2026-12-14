package forms_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/forms"
	"github.com/doodlemania2/claviger/tests"
)

// The smsOtp verified flag is server-collected proof: a form without manage
// access can neither set it nor keep it across a number change.
func TestRecordUpsertSMSVerifiedFlag(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	col := core.NewAuthCollection("smsverified")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.AddIndex("idx_smsverified_phone", true, "phone", "phone != ''")
	col.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}

	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	// a proven record, written by the server
	proven := core.NewRecord(col)
	proven.SetEmail("proven@example.com")
	proven.SetPassword("1234567890")
	proven.Set("phone", "+12125550123")
	proven.Set("phoneVerified", true)

	if err := app.Save(proven); err != nil {
		t.Fatal(err)
	}

	reload := func(t *testing.T) *core.Record {
		t.Helper()

		r, err := app.FindRecordById(col, proven.Id)
		if err != nil {
			t.Fatal(err)
		}

		return r
	}

	t.Run("create cannot set the flag", func(t *testing.T) {
		r := core.NewRecord(col)
		form := forms.NewRecordUpsert(app, r)
		form.Load(map[string]any{
			"email": "new@example.com", "password": "1234567890", "passwordConfirm": "1234567890",
			"phone": "+12125550199", "phoneVerified": true,
		})

		if err := form.Submit(); err != nil {
			t.Fatal(err)
		}

		if r.GetBool("phoneVerified") {
			t.Fatal("a created record kept a client-supplied verified flag")
		}
	})

	t.Run("an unrelated edit keeps the flag", func(t *testing.T) {
		r := reload(t)
		form := forms.NewRecordUpsert(app, r)
		form.Load(map[string]any{"phoneVerified": false})

		if err := form.Submit(); err != nil {
			t.Fatal(err)
		}

		if !reload(t).GetBool("phoneVerified") {
			t.Fatal("an edit that kept the number lost the server-proven flag")
		}
	})

	t.Run("the owner cannot change the number", func(t *testing.T) {
		r := reload(t)
		form := forms.NewRecordUpsert(app, r)
		form.Load(map[string]any{"phone": "+12125550124"})

		if err := form.Submit(); err == nil {
			t.Fatal("an owner changed a number that was set")
		}

		if !reload(t).GetBool("phoneVerified") {
			t.Fatal("a refused change dropped the flag")
		}
	})

	t.Run("a manager's number change drops the flag", func(t *testing.T) {
		r := reload(t)
		form := forms.NewRecordUpsert(app, r)
		form.GrantManagerAccess()
		form.Load(map[string]any{"phone": "+12125550124"})

		if err := form.Submit(); err != nil {
			t.Fatal(err)
		}

		if reload(t).GetBool("phoneVerified") {
			t.Fatal("a new number kept the verified flag")
		}
	})

	t.Run("manage access may set it", func(t *testing.T) {
		r := reload(t)
		form := forms.NewRecordUpsert(app, r)
		form.GrantManagerAccess()
		form.Load(map[string]any{"phoneVerified": true})

		if err := form.Submit(); err != nil {
			t.Fatal(err)
		}

		if !reload(t).GetBool("phoneVerified") {
			t.Fatal("a manager could not set the flag")
		}
	})
}
