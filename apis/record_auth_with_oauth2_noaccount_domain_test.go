package apis

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOAuth2EmailDomainCutsOnRuneBoundary(t *testing.T) {
	// 2-byte runes: 253 is odd, so a byte cut lands inside a rune
	email := "a@" + strings.Repeat("é", 200)
	got := oauth2EmailDomain(email)

	if !utf8.ValidString(got) {
		t.Fatalf("domain is not valid UTF-8: %q", got)
	}
	if len(got) > maxLoggedEmailDomain {
		t.Fatalf("domain is %d bytes, max %d", len(got), maxLoggedEmailDomain)
	}
}
