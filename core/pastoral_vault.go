package core

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Fork-local (Claviger #86, 86-6 stage 2): the author vault for sealed
// pastoral notes. See docs/pastoral-notes.md ("The author vault") and the
// design spike docs/spikes/86-6-owner-key-vault.md.
//
// A vault note is encrypted in the author's browser. The server stores a
// ciphertext envelope in the note's body and the author's wrapped vault key
// in _pastoralVaultKeys. It never receives the note text, the content key,
// the WebAuthn PRF output or the recovery key, and it cannot decrypt anything.
// This file holds the constants, the opt-in check and the format checks.
// The hooks that apply them are in pastoral_vault_hooks.go, the key rows in
// pastoral_vault_keys.go.

const (
	CollectionNamePastoralVaultKeys = "_pastoralVaultKeys"

	// PastoralVaultSetting is the key in _orgs.settings that opts the org in.
	// It is off unless it is the boolean true.
	PastoralVaultSetting = "pastoralVault"

	AuditActionVaultEnroll  = "pastoral_vault_enroll"
	AuditActionVaultReplace = "pastoral_vault_replace"

	// VaultEnvelopePrefix starts every vault note body: version 1 of the format.
	VaultEnvelopePrefix = "clv1"

	// VaultPlaintextMax is the longest note (in UTF-8 bytes) the hosted page
	// encrypts. With base64url (4/3) the envelope stays under the field limit.
	VaultPlaintextMax = 12000

	vaultSlotSaltLen = 16
	vaultIVLen       = 12
	vaultGCMTagLen   = 16
	vaultKeyLen      = 32
	vaultCredIDMax   = 1024
)

var vaultB64 = base64.RawURLEncoding

var vaultKeyIDRe = regexp.MustCompile(`^[a-z0-9]{15}$`)

// PastoralVaultEnabled reports whether the org opted in to the author vault.
func PastoralVaultEnabled(org *Record) bool {
	if org == nil {
		return false
	}

	v, _ := orgSettings(org)[PastoralVaultSetting].(bool)

	return v
}

// IsVaultNote reports whether the pastoral note is a vault note.
func IsVaultNote(note *Record) bool {
	if note == nil || note.Collection() == nil || note.Collection().Fields.GetByName("vault") == nil {
		return false
	}

	return note.GetBool("vault")
}

// VaultEnvelope is the parsed body of a vault note:
//
//	clv1.<keyId>.<wrapIV>.<wrappedCEK>.<iv>.<ciphertext>
//
// every part after the prefix is base64url without padding (the key id is the
// plain id of the author's _pastoralVaultKeys row). WrappedCEK is the content
// key sealed under the author's vault key with AES-256-GCM; Ciphertext is the
// note sealed under the content key with AES-256-GCM. The server only checks
// the shape.
type VaultEnvelope struct {
	KeyId      string
	WrapIV     []byte
	WrappedCEK []byte
	IV         []byte
	Ciphertext []byte
}

var errVaultEnvelope = errors.New("a vault note body must be a clv1 ciphertext envelope made in the browser; the server never accepts plaintext for a vault note")

// ParseVaultEnvelope checks the shape of a vault note body and returns its
// parts. It cannot prove that the bytes are ciphertext, but it refuses
// anything that looks like text.
func ParseVaultEnvelope(body string) (*VaultEnvelope, error) {
	parts := strings.Split(body, ".")
	if len(parts) != 6 || parts[0] != VaultEnvelopePrefix || !vaultKeyIDRe.MatchString(parts[1]) {
		return nil, errVaultEnvelope
	}

	raw, ok := decodeVaultParts(parts[2:])
	if !ok {
		return nil, errVaultEnvelope
	}

	env := &VaultEnvelope{KeyId: parts[1], WrapIV: raw[0], WrappedCEK: raw[1], IV: raw[2], Ciphertext: raw[3]}

	if len(env.WrapIV) != vaultIVLen || len(env.WrappedCEK) != vaultKeyLen+vaultGCMTagLen ||
		len(env.IV) != vaultIVLen || len(env.Ciphertext) <= vaultGCMTagLen || looksLikeText(env.Ciphertext) {
		return nil, errVaultEnvelope
	}

	return env, nil
}

func decodeVaultParts(parts []string) ([][]byte, bool) {
	out := make([][]byte, len(parts))

	for i, p := range parts {
		b, err := vaultB64.Strict().DecodeString(p)
		if err != nil {
			return nil, false
		}

		out[i] = b
	}

	return out, true
}

// looksLikeText is true for bytes that are valid UTF-8 without control
// characters: what a plaintext note encoded by mistake would be. Real AES-GCM
// output of 17 bytes or more is almost never this (less than one in a
// million); the page retries with a new IV when it happens.
func looksLikeText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}

	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}

	return true
}

// ValidateVaultWrap checks a wrapped vault key (a slot):
//
//	<salt>.<iv>.<ciphertext>
//
// base64url parts: a 16-byte HKDF salt, a 12-byte AES-GCM IV and the 32-byte
// vault key sealed with its 16-byte tag (48 bytes).
func ValidateVaultWrap(s string) error {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return errors.New("a wrapped vault key has three base64url parts")
	}

	want := []int{vaultSlotSaltLen, vaultIVLen, vaultKeyLen + vaultGCMTagLen}

	for i, p := range parts {
		b, err := vaultB64.Strict().DecodeString(p)
		if err != nil || len(b) != want[i] {
			return fmt.Errorf("part %d of a wrapped vault key is not %d bytes of base64url", i+1, want[i])
		}
	}

	return nil
}

// ValidateVaultCredentialId checks the credential id of the PRF slot: base64url.
func ValidateVaultCredentialId(s string) error {
	if s == "" || len(s) > vaultCredIDMax {
		return errors.New("the credential id is missing or too long")
	}

	if _, err := vaultB64.Strict().DecodeString(s); err != nil {
		return errors.New("the credential id must be base64url")
	}

	return nil
}
