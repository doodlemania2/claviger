package apis_test

import (
	"net/http"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// M7: the smsOtp verifiedField is proof the server collected (a code sent to
// that number). A client must not be able to write it, or phone_number_verified
// in the OIDC claims would vouch for a number nobody proved.
func TestSMSVerifiedFieldIsNotClientWritable(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)

	col := core.NewAuthCollection("m7bidders")
	col.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	col.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	col.AddIndex("idx_m7bidders_phone", true, "phone", "phone != ''")
	rule := ""
	own := "id = @request.auth.id"
	col.CreateRule = &rule
	col.UpdateRule = &own
	col.ViewRule = &own
	col.SMSOTP = core.SMSOTPConfig{
		Enabled: true, PhoneField: "phone", VerifiedField: "phoneVerified", AllowedRegions: []string{"US"},
	}
	if err := env.app.Save(col); err != nil {
		t.Fatal(err)
	}

	// create with the flag set: it must come out false
	status, body := env.do(http.MethodPost, "/api/collections/m7bidders/records", map[string]any{
		"email": "m7@example.com", "password": "1234567890", "passwordConfirm": "1234567890",
		"phone": "+12125550123", "phoneVerified": true,
	}, "")
	if status != http.StatusOK {
		t.Fatalf("create: %d %v", status, body)
	}
	id, _ := body["id"].(string)
	rec, err := env.app.FindRecordById("m7bidders", id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.GetBool("phoneVerified") {
		t.Fatal("a client-supplied phoneVerified=true survived account creation")
	}

	// update as the owner
	token, err := rec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	if s, b := env.do(http.MethodPatch, "/api/collections/m7bidders/records/"+id, map[string]any{"phoneVerified": true}, token); s != http.StatusOK {
		t.Fatalf("update: %d %v", s, b)
	}
	if rec, _ = env.app.FindRecordById("m7bidders", id); rec.GetBool("phoneVerified") {
		t.Fatal("a client-supplied phoneVerified=true survived an owner update")
	}

	// a server-proven flag survives unrelated edits but not a number change
	rec.Set("phoneVerified", true)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if s, b := env.do(http.MethodPatch, "/api/collections/m7bidders/records/"+id, map[string]any{"phoneVerified": false}, token); s != http.StatusOK {
		t.Fatalf("unrelated edit: %d %v", s, b)
	}
	if rec, _ = env.app.FindRecordById("m7bidders", id); !rec.GetBool("phoneVerified") {
		t.Fatal("an edit that kept the number lost the server-proven flag")
	}

	// the owner cannot change the number at all (TDP-1047 U6), so the flag is
	// never at stake through the API; a change by the server drops it
	if s, _ := env.do(http.MethodPatch, "/api/collections/m7bidders/records/"+id, map[string]any{"phone": "+12125550125"}, token); s != http.StatusBadRequest {
		t.Fatalf("owner number change: %d, want 400", s)
	}
	rec.Set("phone", "+12125550125")
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if rec, _ = env.app.FindRecordById("m7bidders", id); rec.GetBool("phoneVerified") {
		t.Fatal("a new number kept the verified flag")
	}
}
