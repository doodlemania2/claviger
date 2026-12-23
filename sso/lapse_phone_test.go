package sso_test

import (
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local (Claviger #92): the number for text message sign-in of a member who
// comes back after a domain lapse may be the one of whoever had the mailbox.

const lapsePhone = "+12125550177"

// newLapsedPhoneEnv: ann is suspended by a lapse and has a proved number.
func newLapsedPhoneEnv(t *testing.T, required bool, since string) (*covEnv, *core.Record) {
	t.Helper()

	env := newCovEnv(t)

	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	users.Fields.Add(&core.TextField{Name: "phone", Max: 20, Required: required}, &core.BoolField{Name: "phoneVerified"})
	users.AddIndex("idx_users_phone", true, "phone", "phone != ''")
	users.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}

	if err := env.app.Save(users); err != nil {
		t.Fatal(err)
	}

	u := core.NewRecord(users)
	u.SetEmail("ann@" + covDomain)
	u.SetPassword("password123")
	u.SetVerified(true)
	u.Set("phone", lapsePhone)
	u.Set("phoneVerified", true)

	if err := env.app.Save(u); err != nil {
		t.Fatal(err)
	}

	if err := core.RecordSMSNumberProof(env.app, u); err != nil {
		t.Fatal(err)
	}

	members, err := env.app.FindCollectionByNameOrId(core.CollectionNameOrgMembers)
	if err != nil {
		t.Fatal(err)
	}

	m := core.NewRecord(members)
	m.Id = core.GenerateDefaultRandomId() // saved without hooks
	m.Load(map[string]any{
		"org": covOrg, "user": u.Id, "role": "member", "status": "suspended", "source": "sso",
		"ssoLapsedDomain": covDomain, "ssoLapsedSince": since,
	})

	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(m); err != nil {
		t.Fatal(err)
	}

	return env, u
}

func TestLapseReturnResetsTheTextSignInNumber(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		required bool
		phone    string
		audit    string
	}{
		"the number goes": {false, "", `"phone":"removed"`},
		"a number that has to stay loses its proof": {true, lapsePhone, `"phone":"unconfirmed"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The proof is older than the lapse here, and says nothing: its row is
			// written once and stays when the number is changed and proved again.
			env, u := newLapsedPhoneEnv(t, tc.required, "2099-01-01 00:00:00.000Z")

			out, err := env.login("ann@" + covDomain)
			if err != nil {
				t.Fatal(err)
			}

			if m, err := core.FindOrgMember(env.app, covOrg, u.Id); err != nil || m.GetString("status") != "active" || out.User.Id != u.Id {
				t.Fatalf("ann should be back: %v", err)
			}

			fresh, err := env.app.FindRecordById("users", u.Id)
			if err != nil {
				t.Fatal(err)
			}

			if fresh.GetString("phone") != tc.phone || fresh.GetBool("phoneVerified") {
				t.Errorf("phone %q, verified %v", fresh.GetString("phone"), fresh.GetBool("phoneVerified"))
			}

			if proved, err := core.HasSMSNumberProof(env.app, fresh); err != nil || proved {
				t.Errorf("a code on the number still signs in: %v", err)
			}

			rows, err := env.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_lapse_return'", "", 0, 0)
			if err != nil || len(rows) != 1 || !strings.Contains(rows[0].GetString("meta"), tc.audit) {
				t.Errorf("the audit entry must say what happened to the number: %v %v", rows, err)
			}
		})
	}
}

// addLink stores a linked sign-in from before the lapse, without hooks.
func addLink(t *testing.T, app core.App, u *core.Record, provider, subject string) {
	t.Helper()

	link := core.NewExternalAuth(app)
	link.Id = core.GenerateDefaultRandomId()
	link.SetCollectionRef(u.Collection().Id)
	link.SetRecordRef(u.Id)
	link.SetProvider(provider)
	link.SetProviderId(subject)
	link.SetRaw("created", linkedAt())
	link.SetRaw(core.ExternalAuthOriginField, core.ExternalAuthOriginSignUp)

	if err := app.UnsafeWithoutHooks().SaveNoValidate(link); err != nil {
		t.Fatal(err)
	}
}

func linkedAt() types.DateTime {
	at, _ := types.ParseDateTime("2020-01-02 03:04:05.000Z")
	return at
}

// Without a verified address, the first code on the kept number would take the
// account over. The provider vouches for the address, so it is one. Verifying it
// drops the linked sign-ins, except the one the person just used, and the audit
// entry counts them.
func TestLapseReturnWithAKeptNumberVerifiesTheAddress(t *testing.T) {
	t.Parallel()

	env, u := newLapsedPhoneEnv(t, true, "2099-01-01 00:00:00.000Z")

	u.SetVerified(false)
	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(u); err != nil {
		t.Fatal(err)
	}

	addLink(t, env.app, u, "sso:"+covConn, "sub-ann@"+covDomain)
	addLink(t, env.app, u, "google", "someone")

	if _, err := env.login("ann@" + covDomain); err != nil {
		t.Fatal(err)
	}

	fresh, err := env.app.FindRecordById("users", u.Id)
	if err != nil {
		t.Fatal(err)
	}

	if owned, err := core.HasProvedEmail(env.app, fresh); err != nil || !owned || fresh.GetString("phone") != lapsePhone {
		t.Fatalf("a code on %q would take the account over: %v", fresh.GetString("phone"), err)
	}

	links, err := env.app.FindAllExternalAuthsByRecord(fresh)
	if err != nil || len(links) != 1 || links[0].Provider() != "sso:"+covConn || links[0].ProviderId() != "sub-ann@"+covDomain {
		t.Fatalf("only the sign-in just used stays: %v %v", links, err)
	}

	if !links[0].GetDateTime("created").Equal(linkedAt()) || links[0].Origin() != core.ExternalAuthOriginSignUp {
		t.Errorf("the link must keep its age and origin: %v %q", links[0].GetDateTime("created"), links[0].Origin())
	}

	rows, err := env.app.FindRecordsByFilter(core.CollectionNameAuditLog, "action='sso_lapse_return'", "", 0, 0)
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].GetString("meta"), `"links":1`) ||
		!strings.Contains(rows[0].GetString("meta"), `"linkPutBack":true`) {
		t.Errorf("the audit entry must count the other link and name the one put back: %v %v", rows, err)
	}
}

// A collection stored before smsOtp.verifiedField was required.
func TestLapseReturnWithANumberThatCannotBeResetIsAFault(t *testing.T) {
	t.Parallel()

	env, u := newLapsedPhoneEnv(t, true, "")

	users := u.Collection()
	users.SMSOTP.VerifiedField = ""

	if err := env.app.UnsafeWithoutHooks().SaveNoValidate(users); err != nil {
		t.Fatal(err)
	}

	if err := env.app.ReloadCachedCollections(); err != nil {
		t.Fatal(err)
	}

	_, err := env.login("ann@" + covDomain)

	if e, ok := sso.AsError(err); !ok || e.Code != "phone_not_resettable" || !e.IsFault() {
		t.Fatalf("want a fault that names the setting, got %v", err)
	}

	if m, err := core.FindOrgMember(env.app, covOrg, u.Id); err != nil || m.GetString("status") != "suspended" {
		t.Errorf("the membership must stay suspended: %v", err)
	}
}
