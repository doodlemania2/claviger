package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// A save that replaces a verified number and sets the flag to false on purpose
// (a superuser PATCH {phone, phoneVerified:false}) forces the account to prove
// the new number from scratch: no proof row is written for it, so the first
// code on the number is a first proof and removes a pre-creator's credentials.
func TestSMSNumberChangeWithTheFlagSetOffWritesNoProof(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	col := core.NewAuthCollection("explicitbidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
	col.AddIndex("idx_explicitbidders_phone", true, "phone", "phone != ''")
	col.PasswordAuth.Enabled = true
	col.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	rec := core.NewRecord(col)
	rec.Set("phone", "+12125550100")
	rec.Set("phoneVerified", true)
	rec.SetRandomPassword()
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	rec, err := app.FindRecordById(col, rec.Id)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("phone", "+12125550199")
	rec.Set("phoneVerified", false)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	if has, _ := core.HasSMSNumberProof(app, rec); has {
		t.Error("a proof row was written for a number the save declared unproved")
	}
}
