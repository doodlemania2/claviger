package forms_test

import (
	"errors"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/forms"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/dialect"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/go-sql-driver/mysql"
)

func phoneGrantFixture(t *testing.T, enabled bool) (*tests.TestApp, *core.Collection, *core.Record) {
	t.Helper()

	app, _ := tests.NewTestApp()
	t.Cleanup(app.Cleanup)

	col := core.NewAuthCollection("grantbidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.AddIndex("idx_grantbidders_phone", true, "phone", "phone != ''")
	col.SMSOTP = core.SMSOTPConfig{Enabled: enabled, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	// verified by an operator: no proof row
	rec := core.NewRecord(col)
	rec.SetEmail("member@example.com")
	rec.SetPassword("1234567890")
	rec.Set("phone", "+12125550100")
	rec.Set("phoneVerified", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	loaded, err := app.FindRecordById(col, rec.Id)
	if err != nil {
		t.Fatal(err)
	}

	return app, col, loaded
}

// With the sign-in off, the owner can swap the number (nothing locks it). The
// account must then count as unproved, so that when the sign-in is turned on
// the real holder of the number is not mistaken for a returning user.
func TestRecordUpsertSMSNumberSwapOfAnOperatorVerifiedAccountWritesNoProof(t *testing.T) {
	t.Parallel()

	app, _, rec := phoneGrantFixture(t, false)

	form := forms.NewRecordUpsert(app, rec)
	form.Load(map[string]any{"phone": "+12125550199"})
	if err := form.Submit(); err != nil {
		t.Fatal(err)
	}

	if has, _ := core.HasSMSNumberProof(app, rec); has {
		t.Error("a proof row was written for the owner's own swap")
	}
	if rec.GetBool("phoneVerified") {
		t.Error("the flag survived a number change")
	}
}

// A phone-key change of an operator-verified account leaves its proof row.
func TestRecordUpsertSMSGrantedPhoneChangeWritesTheProof(t *testing.T) {
	t.Parallel()

	app, _, rec := phoneGrantFixture(t, true)

	form := forms.NewRecordUpsert(app, rec)
	form.GrantPhoneChange()
	form.Load(map[string]any{"phone": "+12125550199"})
	if err := form.Submit(); err != nil {
		t.Fatal(err)
	}

	if has, _ := core.HasSMSNumberProof(app, rec); !has {
		t.Error("the change left no proof row")
	}
	if rec.GetBool("phoneVerified") {
		t.Error("the flag survived a number change")
	}
}

type retryableErr struct{}

func (retryableErr) Error() string    { return "serialization failure" }
func (retryableErr) SQLState() string { return "40001" }

// On an engine that retries transactions, an attempt that is rolled back after
// the hook cleared the flag in memory must not make the next attempt skip the
// proof row. Only PostgreSQL (and the other server engines) retry.
func TestRecordUpsertSMSGrantedPhoneChangeSurvivesARetriedTransaction(t *testing.T) {
	if !tests.IsPostgres() {
		t.Skip("only a server engine retries a transaction")
	}

	app, _, rec := phoneGrantFixture(t, true)

	attempts := 0
	app.OnRecordUpdateExecute().Bind(&hook.Handler[*core.RecordEvent]{
		Id:       "retryOnce",
		Priority: 1000,
		Func: func(e *core.RecordEvent) error {
			if err := e.Next(); err != nil {
				return err
			}
			attempts++
			if attempts == 1 {
				if core.DialectOf(app).Name() == dialect.MySQLName {
					return &mysql.MySQLError{Number: 1213, Message: "Deadlock found"}
				}
				return errors.Join(retryableErr{})
			}

			return nil
		},
	})

	form := forms.NewRecordUpsert(app, rec)
	form.GrantPhoneChange()
	form.Load(map[string]any{"phone": "+12125550199"})
	if err := form.Submit(); err != nil {
		t.Fatal(err)
	}

	if attempts < 2 {
		t.Fatalf("the transaction was not retried (%d attempts)", attempts)
	}
	if has, _ := core.HasSMSNumberProof(app, rec); !has {
		t.Error("the retried change left no proof row")
	}
	if rec.GetBool("phoneVerified") {
		t.Error("the flag survived a number change")
	}
}
