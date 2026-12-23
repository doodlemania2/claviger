package mails_test

import (
	"html"
	"strings"
	"testing"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/mails"
	"github.com/doodlemania2/claviger/tests"
	"github.com/doodlemania2/claviger/tools/i18n"
)

func TestSendSSOLapseReturnNoticeNamesThePhoneInEveryLanguage(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	user := covUser(t, app, "ann@x.test")
	org := core.NewRecord(core.NewBaseCollection("orgs"))
	org.Set("name", "Parish")

	seen := map[string]bool{}

	for _, locale := range i18n.Default().Locales() {
		lang := locale.Tag
		app.Settings().Meta.DefaultLanguage = lang

		for reset, key := range map[core.PhoneReset]string{core.PhoneResetRemoved: "phone", core.PhoneResetUnconfirmed: "phoneUnconfirmed", core.PhoneResetNone: ""} {
			app.TestMailer.Reset()

			if err := mails.SendSSOLapseReturnNotice(app, &mails.SSOLapseReturnNotice{
				Org: org, User: user, Domain: "x.test", Since: time.Now(), Removed: core.CredentialsRemoved{Phone: reset},
			}); err != nil {
				t.Fatal(err)
			}

			body := app.TestMailer.Messages()[0].HTML

			for _, k := range []string{"phone", "phoneUnconfirmed"} {
				text := core.I18n(app).Raw(lang, "email.ssoLapseReturn."+k)
				if strings.Contains(body, "; "+html.EscapeString(text)+"<") != (k == key) {
					t.Errorf("%s, %q: %q in the mail: %v", lang, reset, text, k != key)
				}

				seen[text] = true
			}
		}
	}

	if len(seen) != 18 {
		t.Errorf("nine languages with two texts each: %d", len(seen))
	}
}
