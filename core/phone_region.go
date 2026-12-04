package core

import (
	"sort"
	"strings"

	"github.com/doodlemania2/claviger/tools/sms"
)

// Fork-local (Claviger #83): a deliberately small, conservative national to
// E.164 normalizer. It is not a phone-number library: it knows a country code
// and whether a leading national trunk "0" is dropped, and nothing about
// numbering plans. Anything that does not fit counts as no phone.

type phoneRegion struct {
	// code is the country calling code, without "+".
	code string
	// trunk is the national trunk prefix to drop ("0"), or "".
	trunk string
	// nanp marks the +1 group: 10 digits, or 11 with a leading 1.
	nanp bool
}

var nanpRegion = phoneRegion{code: "1", nanp: true}

var phoneRegions = func() map[string]phoneRegion {
	m := map[string]phoneRegion{
		"GB": {code: "44", trunk: "0"},
		"IE": {code: "353", trunk: "0"},
		"DE": {code: "49", trunk: "0"},
		"FR": {code: "33", trunk: "0"},
		"ES": {code: "34"},
		"IT": {code: "39"}, // a leading 0 is part of the number
		"PT": {code: "351"},
		"NL": {code: "31", trunk: "0"},
		"BE": {code: "32", trunk: "0"},
		"MX": {code: "52"},
		"BR": {code: "55", trunk: "0"},
		"PH": {code: "63", trunk: "0"},
		"KR": {code: "82", trunk: "0"},
		"VN": {code: "84", trunk: "0"},
		"CN": {code: "86", trunk: "0"},
		"AU": {code: "61", trunk: "0"},
		"NZ": {code: "64", trunk: "0"},
	}

	// The +1 group (US, Canada and the Caribbean/Pacific NANP regions).
	for _, r := range []string{
		"US", "CA", "AG", "AI", "AS", "BB", "BM", "BS", "DM", "DO", "GD", "GU", "JM",
		"KN", "KY", "LC", "MP", "MS", "PR", "SX", "TC", "TT", "VC", "VG", "VI",
	} {
		m[r] = nanpRegion
	}

	return m
}()

// PhoneRegions returns the supported ISO 3166 alpha-2 codes, sorted.
func PhoneRegions() []string {
	out := make([]string, 0, len(phoneRegions))
	for r := range phoneRegions {
		out = append(out, r)
	}
	sort.Strings(out)

	return out
}

// IsPhoneRegion reports whether region (case-insensitive) is supported.
func IsPhoneRegion(region string) bool {
	_, ok := phoneRegions[strings.ToUpper(strings.TrimSpace(region))]

	return ok
}

func phoneDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

// NormalizePhoneRegion is [NormalizePhone] with a default region for numbers
// without a leading "+". An empty or unknown region keeps the strict
// behavior. It returns "" for anything it cannot place with confidence.
func NormalizePhoneRegion(s, region string) string {
	if p := NormalizePhone(s); p != "" {
		return p
	}

	r, ok := phoneRegions[strings.ToUpper(strings.TrimSpace(region))]
	if !ok {
		return ""
	}

	s = strings.Map(func(c rune) rune {
		switch c {
		case ' ', '-', '.', '(', ')', '\u00a0':
			return -1
		}

		return c
	}, strings.TrimSpace(s))

	// Digits only; "+", "00" (an international prefix we do not rewrite),
	// extensions and letters are all refused.
	if !phoneDigitsOnly(s) || strings.HasPrefix(s, "00") {
		return ""
	}

	var national string

	switch {
	case r.nanp:
		switch {
		case len(s) == 10:
			national = s
		case len(s) == 11 && s[0] == '1':
			national = s[1:]
		default:
			return ""
		}
		// NANP area and exchange codes never start with 0 or 1.
		if national[0] < '2' || national[3] < '2' {
			return ""
		}
	default:
		national = s
		if r.trunk != "" {
			national = strings.TrimPrefix(national, r.trunk)
		}
	}

	if national == "" {
		return ""
	}

	out := "+" + r.code + national
	if sms.ValidateE164(out) != nil {
		return ""
	}

	return out
}

// ---- region of an E.164 number (Claviger #178) ------------------------------
//
// The +1 group shares one calling code, so the area code tells the region
// apart. Anything not listed below is a US area code. Service codes that can
// cost money or reach no person (toll-free, 900 premium, personal 5XX,
// government 710) belong to no region, so no allowlist admits them. That is
// what keeps a "US only" text-message sign-in away from Caribbean and premium
// numbers, the usual SMS pumping (toll fraud) targets.

var nanpAreaRegions = func() map[string]string {
	m := map[string]string{
		// Caribbean, Atlantic and Pacific NANP members and US territories
		"242": "BS", "246": "BB", "264": "AI", "268": "AG", "284": "VG", "340": "VI",
		"345": "KY", "441": "BM", "473": "GD", "649": "TC", "658": "JM", "876": "JM",
		"664": "MS", "670": "MP", "671": "GU", "684": "AS", "721": "SX", "758": "LC",
		"767": "DM", "784": "VC", "787": "PR", "939": "PR", "809": "DO", "829": "DO",
		"849": "DO", "868": "TT", "869": "KN",
	}

	for _, ac := range []string{
		"204", "226", "236", "249", "250", "257", "263", "289", "306", "343", "354", "365", "367",
		"368", "382", "387", "403", "416", "418", "428", "431", "437", "438", "450", "460", "468",
		"474", "506", "514", "519", "548", "579", "581", "584", "587", "604", "613", "639", "647",
		"672", "683", "705", "709", "742", "753", "778", "780", "782", "807", "819", "825", "867",
		"873", "879", "902", "905", "942",
	} {
		m[ac] = "CA"
	}

	// no region: toll-free, premium, non-geographic and service codes
	for _, ac := range []string{
		"800", "833", "844", "855", "866", "877", "888", "822", "880", "881", "882", "883", "884",
		"885", "886", "887", "889", "900", "976", "500", "521", "522", "523", "524", "525", "526",
		"527", "528", "529", "532", "533", "535", "538", "542", "543", "544", "545", "546", "547",
		"549", "550", "552", "553", "554", "556", "558", "566", "569", "577", "578", "588", "589",
		"600", "622", "700", "710", "456", "555", "950", "958", "959",
	} {
		m[ac] = ""
	}

	return m
}()

// PhoneRegionOf returns the ISO 3166 region of an E.164 number among the
// supported regions, or "" when it is not one of them (or is a +1 service
// number). Only the country calling code (and the +1 area code) is read.
func PhoneRegionOf(e164 string) string {
	if !strings.HasPrefix(e164, "+") || !phoneDigitsOnly(e164[1:]) {
		return ""
	}

	digits := e164[1:]

	if strings.HasPrefix(digits, "1") {
		national := digits[1:]
		if len(national) != 10 || national[0] < '2' || national[3] < '2' {
			return ""
		}

		if r, ok := nanpAreaRegions[national[:3]]; ok {
			return r
		}

		// an N11 code (211, 311, ... 911) is not an area code
		if national[1] == '1' && national[2] == '1' {
			return ""
		}

		return "US"
	}

	// the longest calling code that matches wins (+353 before +35)
	best := ""
	bestLen := 0
	for region, r := range phoneRegions {
		if r.nanp {
			continue
		}
		if strings.HasPrefix(digits, r.code) && len(r.code) > bestLen {
			best, bestLen = region, len(r.code)
		}
	}

	return best
}
