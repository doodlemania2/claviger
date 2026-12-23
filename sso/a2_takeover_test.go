package sso_test

import (
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Security audit 2, A2-1: the number an account was pre-registered with does
// not survive the single sign-on takeover.
func TestA2ProvisionLoginDropsThePreRegisterersPhone(t *testing.T) {
	t.Parallel()

	env := newCovEnv(t)

	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.Fields.Add(&core.TextField{Name: "phone", Max: 20}, &core.BoolField{Name: "phoneVerified"})
	users.AddIndex("idx_users_phone", true, "phone", "phone != ''")
	users.SMSOTP = core.SMSOTPConfig{
		Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"},
	}
	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}

	u := env.seedUser(t, "squat@"+covDomain, false)
	u.Set("phone", "+12125550177")
	u.Set("phoneVerified", true)
	if err := env.app.Save(u); err != nil {
		t.Fatal(err)
	}
	if err := core.RecordSMSNumberProof(env.app, u); err != nil {
		t.Fatal(err)
	}

	if _, err := env.login("squat@" + covDomain); err != nil {
		t.Fatal(err)
	}

	fresh, _ := env.app.FindRecordById("users", u.Id)
	if fresh.GetString("phone") != "" || fresh.GetBool("phoneVerified") {
		t.Fatalf("the pre-registerer's number survived: %q", fresh.GetString("phone"))
	}

	if proved, _ := core.HasSMSNumberProof(env.app, fresh); proved {
		t.Fatal("the proof of the pre-registerer's number survived")
	}
}
