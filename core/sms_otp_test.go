package core_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tests"
)

func TestPhoneRegionOf(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"+12125550123":   "US",
		"+14155550123":   "US",
		"+14165550123":   "CA", // Toronto
		"+16045550123":   "CA", // Vancouver
		"+18765550123":   "JM", // the Caribbean is not "US"
		"+17875550123":   "PR",
		"+14415550123":   "BM",
		"+18095550123":   "DO",
		"+18005550123":   "", // toll-free
		"+18885550123":   "",
		"+19005550123":   "", // premium rate
		"+15005550123":   "", // personal communications
		"+12115550123":   "", // N11 is not an area code
		"+11235550123":   "", // area code starting with 1
		"+1212555012":    "", // too short
		"+447700900123":  "GB",
		"+353861234567":  "IE",
		"+33612345678":   "FR",
		"+61412345678":   "AU",
		"+9715012345678": "", // not a supported region
		"12125550123":    "", // not E.164
		"+1 212 5550123": "",
	}

	for in, want := range cases {
		if got := core.PhoneRegionOf(in); got != want {
			t.Errorf("PhoneRegionOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSMSOTPConfigDefaultsAndRegions(t *testing.T) {
	t.Parallel()

	var c core.SMSOTPConfig
	if c.CodeDuration() != 300 || c.CodeLength() != 6 || c.MessageTemplate() != core.DefaultSMSOTPTemplate {
		t.Fatalf("defaults: %d %d %q", c.CodeDuration(), c.CodeLength(), c.MessageTemplate())
	}

	c.AllowedRegions = []string{"us", " CA "}
	if !c.AllowsRegion("US") || !c.AllowsRegion("CA") || c.AllowsRegion("JM") || c.AllowsRegion("") {
		t.Fatal("region allowlist")
	}
}

func TestSMSOTPCollectionJSONUnchangedWhenOff(t *testing.T) {
	t.Parallel()

	c := core.NewAuthCollection("plain")
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "smsOtp") {
		t.Fatalf("a collection without the option must serialize as before: %s", raw)
	}
}

// smsCollection is an auth collection with a phone and a verified field.
func smsCollection(name string) *core.Collection {
	c := core.NewAuthCollection(name)
	c.Fields.Add(&core.TextField{Name: "phone", Max: 20})
	c.Fields.Add(&core.BoolField{Name: "phoneVerified"})
	c.AddIndex("idx_"+name+"_phone", true, "phone", "phone != ''")
	c.SMSOTP = core.SMSOTPConfig{
		Enabled:        true,
		PhoneField:     "phone",
		VerifiedField:  "phoneVerified",
		AllowedRegions: []string{"US"},
	}

	return c
}

func TestSMSOTPCollectionValidation(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	cases := []struct {
		name   string
		change func(c *core.Collection)
		want   string // a substring of the error, "" for valid
	}{
		{"valid", func(c *core.Collection) {}, ""},
		{"no phone field", func(c *core.Collection) { c.SMSOTP.PhoneField = "" }, "phoneField"},
		{"unknown phone field", func(c *core.Collection) { c.SMSOTP.PhoneField = "nope" }, "phoneField"},
		{"phone field not unique", func(c *core.Collection) { c.Indexes = nil }, "phoneField"},
		{"no verified field", func(c *core.Collection) { c.SMSOTP.VerifiedField = "" }, "verifiedField"},
		{"verified field not bool", func(c *core.Collection) { c.SMSOTP.VerifiedField = "phone" }, "verifiedField"},
		{"no regions", func(c *core.Collection) { c.SMSOTP.AllowedRegions = nil }, "allowedRegions"},
		{"unknown region", func(c *core.Collection) { c.SMSOTP.AllowedRegions = []string{"XX"} }, "allowedRegions"},
		{"sender and links", func(c *core.Collection) {
			c.SMSOTP.SenderName = "Example Co"
			c.SMSOTP.TermsURL = "https://example.com/terms"
			c.SMSOTP.PrivacyURL = "http://localhost:8090/privacy"
		}, ""},
		{"javascript terms url", func(c *core.Collection) { c.SMSOTP.TermsURL = "javascript:alert(1)" }, "termsUrl"},
		{"data privacy url", func(c *core.Collection) { c.SMSOTP.PrivacyURL = "data:text/html,x" }, "privacyUrl"},
		{"relative terms url", func(c *core.Collection) { c.SMSOTP.TermsURL = "/terms" }, "termsUrl"},
		{"http terms url on a public host", func(c *core.Collection) { c.SMSOTP.TermsURL = "http://example.com/terms" }, "termsUrl"},
		{"privacy url with credentials", func(c *core.Collection) { c.SMSOTP.PrivacyURL = "https://user@evil.example/" }, "privacyUrl"},
		{"http terms url on localhost", func(c *core.Collection) { c.SMSOTP.TermsURL = "http://localhost/terms" }, ""},
		{"whitespace sender", func(c *core.Collection) { c.SMSOTP.SenderName = "   " }, "senderName"},
		{"ftp privacy url", func(c *core.Collection) { c.SMSOTP.PrivacyURL = "ftp://example.com/p" }, "privacyUrl"},
		{"sender too long", func(c *core.Collection) { c.SMSOTP.SenderName = strings.Repeat("a", 101) }, "senderName"},
		{"template without code", func(c *core.Collection) { c.SMSOTP.Template = "hello" }, "template"},
		{"duration too short", func(c *core.Collection) { c.SMSOTP.Duration = 10 }, "duration"},
		{"length too short", func(c *core.Collection) { c.SMSOTP.Length = 3 }, "length"},
		{"sign-up with a required email", func(c *core.Collection) {
			c.SMSOTP.SignUp = true
			c.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = true
		}, "signUp"},
		{"sign-up with an optional email", func(c *core.Collection) {
			c.SMSOTP.SignUp = true
			c.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
		}, ""},
		{"sms only", func(c *core.Collection) {
			c.PasswordAuth.Enabled = false
			c.SMSOTP.SignUp = true
			c.Fields.GetByName(core.FieldNameEmail).(*core.EmailField).Required = false
		}, ""},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := smsCollection("sms_v" + string(rune('a'+i)))
			tc.change(c)

			err := app.Save(c)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("expected valid, got %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("expected an error about %s", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("expected an error about %s, got %v", tc.want, err)
			}
		})
	}
}

func TestSMSOTPNumberChangeClearsVerified(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	c := smsCollection("sms_hook")
	if err := app.Save(c); err != nil {
		t.Fatal(err)
	}

	r := core.NewRecord(c)
	r.SetEmail("hook@example.com")
	r.SetPassword("1234567890")
	r.Set("phone", "+12125550123")
	r.Set("phoneVerified", true)
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}

	// hooks see the stored state of a record loaded from the database
	r, _ = app.FindRecordById(c, r.Id)

	// another field changes: the flag stays
	r.SetEmail("hook2@example.com")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}
	if !r.GetBool("phoneVerified") {
		t.Fatal("an unrelated change cleared the flag")
	}

	// the number changes: the flag is cleared
	r, _ = app.FindRecordById(c, r.Id)
	r.Set("phone", "+12125550124")
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := app.FindRecordById(c, r.Id); fresh.GetBool("phoneVerified") {
		t.Fatal("a new number kept the verified flag")
	}

	// a save that changes the number and sets the flag on purpose keeps it
	r, _ = app.FindRecordById(c, r.Id)
	r.Set("phone", "+12125550125")
	r.Set("phoneVerified", true)
	if err := app.Save(r); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := app.FindRecordById(c, r.Id); !fresh.GetBool("phoneVerified") {
		t.Fatal("an explicit verified flag was cleared")
	}
}

func TestSMSOTPDomainBoundOverTheAPIShape(t *testing.T) {
	t.Parallel()

	// a fresh pointer each time: json.Unmarshal writes through an existing one
	off := func() *bool { v := false; return &v }

	col := core.NewAuthCollection("bidders")
	col.SMSOTP = core.SMSOTPConfig{Enabled: true, PhoneField: "phone", AllowedRegions: []string{"US"}, DomainBound: off()}

	if col.SMSOTP.DomainBoundLine() {
		t.Fatal("false must turn the line off")
	}

	// an update body that leaves the key out keeps the stored false
	if err := json.Unmarshal([]byte(`{"smsOtp":{"enabled":true,"phoneField":"phone","allowedRegions":["US"]}}`), col); err != nil {
		t.Fatal(err)
	}
	if col.SMSOTP.DomainBoundLine() {
		t.Fatal("an absent key must not change the stored value")
	}

	// true and null turn it back on, which is what the admin UI switch posts
	for _, body := range []string{`true`, `null`} {
		if err := json.Unmarshal([]byte(`{"smsOtp":{"enabled":true,"phoneField":"phone","allowedRegions":["US"],"domainBound":`+body+`}}`), col); err != nil {
			t.Fatal(err)
		}
		if !col.SMSOTP.DomainBoundLine() {
			t.Fatalf("domainBound %s must turn the line on", body)
		}
		col.SMSOTP.DomainBound = off()
	}

	// false survives a marshal round trip, nil is omitted
	col.SMSOTP.DomainBound = off()
	raw, _ := json.Marshal(col.SMSOTP)
	if !strings.Contains(string(raw), `"domainBound":false`) {
		t.Fatalf("false lost: %s", raw)
	}
	col.SMSOTP.DomainBound = nil
	raw, _ = json.Marshal(col.SMSOTP)
	if strings.Contains(string(raw), "domainBound") {
		t.Fatalf("nil must be omitted: %s", raw)
	}
}

// A collection stored before the verified field became required is listed (and
// so named in the bootstrap warning) without breaking anything.
func TestSMSOTPCollectionsWithoutVerifiedFieldAreListed(t *testing.T) {
	t.Parallel()

	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	old := smsCollection("sms_old")
	old.SMSOTP.VerifiedField = ""
	if err := app.SaveNoValidate(old); err != nil {
		t.Fatal(err)
	}

	ok := smsCollection("sms_ok")
	if err := app.Save(ok); err != nil {
		t.Fatal(err)
	}

	got := core.SMSOTPCollectionsWithoutVerifiedField(app)
	if len(got) != 1 || got[0] != "sms_old" {
		t.Fatalf("got %v, want [sms_old]", got)
	}
}
