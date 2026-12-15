package core_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

// A retried transaction (PostgreSQL, CockroachDB, MySQL) runs the update again
// with the record the first attempt already changed in memory: the verified
// flag is false while the stored one is true. The proof row of the first
// attempt was rolled back, so the second must write it again.
func TestSMSNumberChangeWritesTheProofWhenTheFlagWasAlreadyCleared(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	col := core.NewAuthCollection("retrybidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
	col.AddIndex("idx_retrybidders_phone", true, "phone", "phone != ''")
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
	if has, _ := core.HasSMSNumberProof(app, rec); has {
		t.Fatal("the fixture must have no proof row")
	}

	// the state a retry sees: loaded from the database, flag already cleared in memory
	rec, err := app.FindRecordById(col, rec.Id)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("phone", "+12125550199")
	rec.Set("phoneVerified", false)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	if has, err := core.HasSMSNumberProof(app, rec); err != nil || !has {
		t.Errorf("proof row missing after the retry: %v %v", has, err)
	}
}
