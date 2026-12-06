package core_test

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

func rb64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

func TestParseVaultEnvelope(t *testing.T) {
	t.Parallel()

	good := "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(48) + "." + rb64(12) + "." + rb64(40)

	env, err := core.ParseVaultEnvelope(good)
	if err != nil || env.KeyId != "abcdefghijklmno" || len(env.Ciphertext) != 40 || len(env.WrappedCEK) != 48 {
		t.Fatalf("good envelope: %v %+v", err, env)
	}

	text := base64.RawURLEncoding.EncodeToString([]byte("a plain note that was only base64 encoded"))

	for name, body := range map[string]string{
		"empty":          "",
		"plain text":     "pray for the family",
		"extra part":     good + "." + rb64(4),
		"version":        strings.Replace(good, "clv1", "clv9", 1),
		"key id":         strings.Replace(good, "abcdefghijklmno", "ABC", 1),
		"padding":        good + "=",
		"short iv":       "clv1.abcdefghijklmno." + rb64(8) + "." + rb64(48) + "." + rb64(12) + "." + rb64(40),
		"short wrap":     "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(32) + "." + rb64(12) + "." + rb64(40),
		"tag only":       "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(48) + "." + rb64(12) + "." + rb64(16),
		"encoded text":   "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(48) + "." + rb64(12) + "." + text,
		"not base64url":  "clv1.abcdefghijklmno.+++.///." + rb64(12) + "." + rb64(40),
		"standard b64":   "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(48) + "." + rb64(12) + "." + "ab+/cd+/ef+/",
		"dots in wrap":   "clv1.abcdefghijklmno." + rb64(12) + "." + rb64(48) + "." + "." + rb64(40),
		"nul separators": "clv1\x00abcdefghijklmno",
	} {
		if _, err := core.ParseVaultEnvelope(body); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestValidateVaultWrap(t *testing.T) {
	t.Parallel()

	good := rb64(16) + "." + rb64(12) + "." + rb64(48)
	if err := core.ValidateVaultWrap(good); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "a.b.c", good + "." + rb64(1), rb64(16) + "." + rb64(12) + "." + rb64(47), rb64(15) + "." + rb64(12) + "." + rb64(48)} {
		if core.ValidateVaultWrap(bad) == nil {
			t.Errorf("%q must be refused", bad)
		}
	}

	if core.ValidateVaultCredentialId("") == nil || core.ValidateVaultCredentialId("not base64!") == nil ||
		core.ValidateVaultCredentialId(strings.Repeat("a", 2000)) == nil || core.ValidateVaultCredentialId(rb64(32)) != nil {
		t.Error("credential id checks")
	}
}
