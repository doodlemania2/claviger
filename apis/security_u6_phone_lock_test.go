package apis_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// phoneLockEnv is an smsOtp collection whose owners may update their own record.
func phoneLockEnv(t *testing.T) (*smsEnv, *core.Record, string) {
	t.Helper()

	env := newSMSEnv(t, false)
	own := "id = @request.auth.id"
	env.col.UpdateRule = &own
	env.col.ViewRule = &own
	env.app.Settings().Batch.Enabled = true
	if err := env.app.Save(env.col); err != nil {
		t.Fatal(err)
	}
	if err := env.app.Save(env.app.Settings()); err != nil {
		t.Fatal(err)
	}

	r := env.addBidder("+12125550107")
	token, err := r.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	return env, r, token
}

func phoneLockedIn(body map[string]any) bool {
	return strings.Contains(u6JSON(body), "validation_sms_phone_locked")
}

func u6JSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TDP-1047 U6: once the number is set, its owner cannot change or clear it
// (that would swap a number they proved for one they did not), through the
// records API or through a batch.
func TestSMSOTPPhoneIsLockedForTheOwner(t *testing.T) {
	t.Parallel()

	env, r, token := phoneLockEnv(t)
	url := "/api/collections/bidders/records/" + r.Id

	for name, phone := range map[string]string{"change": "+12125550108", "clear": ""} {
		status, body := env.do(http.MethodPatch, url, map[string]any{"phone": phone}, token)
		if status != http.StatusBadRequest || !phoneLockedIn(body) {
			t.Fatalf("%s through the records API: %d %v", name, status, body)
		}

		status, body = env.do(http.MethodPost, "/api/batch", map[string]any{"requests": []map[string]any{
			{"method": "PATCH", "url": url, "body": map[string]any{"phone": phone}},
		}}, token)
		if status == http.StatusOK || !phoneLockedIn(body) {
			t.Fatalf("%s through a batch: %d %v", name, status, body)
		}
	}

	if fresh, _ := env.app.FindRecordById(env.col, r.Id); fresh.GetString("phone") != "+12125550107" {
		t.Fatalf("the number changed: %q", fresh.GetString("phone"))
	}

	// the same value and other fields are fine
	if status, body := env.do(http.MethodPatch, url, map[string]any{"phone": "+12125550107"}, token); status != http.StatusOK {
		t.Fatalf("the same number: %d %v", status, body)
	}
}

func TestSMSOTPPhoneCanBeSetFromEmptyAndByAManager(t *testing.T) {
	t.Parallel()

	env, r, token := phoneLockEnv(t)
	url := "/api/collections/bidders/records/" + r.Id

	// a manager (superuser) can change it; the verified flag then goes false
	r.Set("phoneVerified", true)
	if err := env.app.Save(r); err != nil {
		t.Fatal(err)
	}
	su := core.NewRecord(u6Collection(t, env, core.CollectionNameSuperusers))
	su.SetEmail("root@example.test")
	su.SetPassword("1234567890")
	if err := env.app.Save(su); err != nil {
		t.Fatal(err)
	}
	suToken, _ := su.NewAuthToken()

	if status, body := env.do(http.MethodPatch, url, map[string]any{"phone": "+12125550109"}, suToken); status != http.StatusOK {
		t.Fatalf("manager change: %d %v", status, body)
	}
	if fresh, _ := env.app.FindRecordById(env.col, r.Id); fresh.GetString("phone") != "+12125550109" || fresh.GetBool("phoneVerified") {
		t.Fatalf("manager change: %q verified %v", fresh.GetString("phone"), fresh.GetBool("phoneVerified"))
	}

	// an account with no number yet may set one
	empty := core.NewRecord(env.col)
	empty.Set("email", "nophone@example.test")
	empty.SetPassword("1234567890")
	if err := env.app.Save(empty); err != nil {
		t.Fatal(err)
	}
	emptyToken, _ := empty.NewAuthToken()
	_ = token

	if status, body := env.do(http.MethodPatch, "/api/collections/bidders/records/"+empty.Id, map[string]any{"phone": "+12125550110"}, emptyToken); status != http.StatusOK {
		t.Fatalf("setting the first number: %d %v", status, body)
	}
}

func u6Collection(t *testing.T, env *smsEnv, name string) *core.Collection {
	t.Helper()

	c, err := env.app.FindCollectionByNameOrId(name)
	if err != nil {
		t.Fatal(err)
	}

	return c
}
