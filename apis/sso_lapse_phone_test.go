package apis_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/sms"
)

// Fork-local (Claviger #92): whoever had the mailbox during the lapse proved a
// number of their own. Where the phone field cannot be empty the number stays,
// and a code on it must be refused.
func TestSSOLapseReturnRefusesACodeOnTheKeptNumber(t *testing.T) {
	e := newReturnEnv(t)

	users, err := e.app.FindCollectionByNameOrId("users")
	orgMust(t, err)
	users.Fields.Add(&core.TextField{Name: "phone", Max: 20, Required: true}, &core.BoolField{Name: "phoneVerified"})
	users.AddIndex("idx_users_phone", true, "phone", "phone != ''")
	users.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"}}
	orgMust(t, e.app.Save(users))

	fake := &fakeSMS{}
	e.app.Store().Set(core.SMSSenderStoreKey, sms.Sender(fake))

	const phone = "+12125550177"

	u := e.ann()
	u.Set("phone", phone)
	u.Set("phoneVerified", true)
	orgMust(t, e.app.Save(u))
	orgMust(t, core.RecordSMSNumberProof(e.app, u))

	if !e.returns() {
		t.Fatal("ann should be back")
	}

	sent := e.must(e.browser().do(http.MethodPost, "/api/collections/users/request-sms-otp", `{"phone":"`+phone+`"}`, nil), 200)

	for range 100 {
		if len(fake.messages()) > 0 {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	if len(fake.messages()) == 0 {
		t.Fatal("no code was sent")
	}

	body, _ := json.Marshal(map[string]any{"otpId": sent["otpId"], "code": strings.Fields(fake.messages()[0].Body)[0]})

	if res := e.browser().do(http.MethodPost, "/api/collections/users/auth-with-sms-otp", string(body), nil); res.Code == http.StatusOK {
		t.Fatalf("a code on the number signs in to the restored role: %s", res.Body)
	}

	if e.memberOf(orgP1, annMail).GetString("status") != "active" || e.ann().Email() != annMail {
		t.Fatal("the refused code changes nothing")
	}
}
