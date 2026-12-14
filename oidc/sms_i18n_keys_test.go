package oidc_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The catalog carries no string for the phone-locked error (no hosted page
// changes a number), and the "too many" text does not claim a cause that is only one of three
// (the number, the address or the collection).
func TestSMSStringsAreUsedAndGeneric(t *testing.T) {
	t.Parallel()

	for _, lang := range []string{"en", "ar", "es", "fr", "ko", "pt-BR", "tl", "vi", "zh-Hans"} {
		raw, err := os.ReadFile("../tools/i18n/locales/" + lang + ".json")
		if err != nil {
			t.Fatal(err)
		}

		var catalog map[string]string
		if err := json.Unmarshal(raw, &catalog); err != nil {
			t.Fatal(err)
		}

		for key := range catalog {
			// no hosted page changes a number, so nothing shows this error
			if key == "js.sms.phoneLocked" {
				t.Errorf("%s: %s is not used by any hosted page", lang, key)
			}
		}
	}

	var en map[string]string
	raw, _ := os.ReadFile("../tools/i18n/locales/en.json")
	_ = json.Unmarshal(raw, &en)
	if strings.Contains(en["js.sms.tooMany"], "this number") {
		t.Errorf("js.sms.tooMany still says 'this number': %q", en["js.sms.tooMany"])
	}
}
