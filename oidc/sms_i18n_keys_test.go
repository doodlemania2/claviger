package oidc_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The catalogs carry no string for the phone-locked error (no hosted page
// changes a number), and the "too many" text of every language stays generic:
// it does not claim a cause that is only one of three (the number, the address
// or the collection). The wording is pinned per language; a change is a review.
func TestSMSStringsAreUsedAndGeneric(t *testing.T) {
	t.Parallel()

	generic := map[string]string{
		"ar":      "تم طلب عدد كبير جدًا من الرموز. يُرجى المحاولة لاحقًا.",
		"en":      "Too many codes were requested. Please try again later.",
		"es":      "Se solicitaron demasiados códigos. Inténtelo de nuevo más tarde.",
		"fr":      "Trop de codes ont été demandés. Veuillez réessayer plus tard.",
		"ko":      "너무 많은 코드가 요청되었습니다. 나중에 다시 시도하세요.",
		"pt-BR":   "Muitos códigos foram solicitados. Tente novamente mais tarde.",
		"tl":      "Masyadong maraming code ang hiniling. Pakisubukang muli mamaya.",
		"vi":      "Đã yêu cầu quá nhiều mã. Vui lòng thử lại sau.",
		"zh-Hans": "请求的验证码过多。请稍后再试。",
	}

	files, err := filepath.Glob("../tools/i18n/locales/*.json")
	if err != nil || len(files) != len(generic) {
		t.Fatalf("locale files: %d (%v), want %d", len(files), err, len(generic))
	}

	for _, file := range files {
		lang := strings.TrimSuffix(filepath.Base(file), ".json")

		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}

		var catalog map[string]string
		if err := json.Unmarshal(raw, &catalog); err != nil {
			t.Fatalf("%s: %v", lang, err)
		}

		// no hosted page changes a number, so nothing shows this error
		if _, ok := catalog["js.sms.phoneLocked"]; ok {
			t.Errorf("%s: js.sms.phoneLocked is not used by any hosted page", lang)
		}

		want, known := generic[lang]
		if !known {
			t.Errorf("%s: a locale this test does not pin", lang)
		} else if catalog["js.sms.tooMany"] != want {
			t.Errorf("%s: js.sms.tooMany = %q, want the generic %q", lang, catalog["js.sms.tooMany"], want)
		}
	}
}
