package sso

import (
	"encoding/base64"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"

	"github.com/doodlemania2/claviger/sso/samltest"
)

const encNonce = "nonce1234567890123456789012345678"

// encConn is a connection that takes encrypted assertions.
func encConn(idp *samltest.IdP, keys []spKey) *Connection {
	return spWithKeys(samlConn(idp, map[string]any{"encryptedAssertions": true}), keys)
}

func TestSAMLEncryptedAssertion(t *testing.T) {
	idp := samltest.New(t)
	keys := mustKeys(t, nil, SAMLKeysCreate)
	enc := certOf(t, keys[0].Encryption.Cert)
	sig := certOf(t, keys[0].Signing.Cert)

	const me, evil = "a@example.org", "ceo@example.org"

	for _, tc := range []struct {
		name    string
		opts    samltest.Options
		off     bool   // the connection does not take encrypted assertions
		wantErr string // "" = accepted, "x" = refused for any reason
	}{
		{name: "AES-256-GCM, signed assertion inside", opts: samltest.Options{Email: me, EncryptTo: enc}},
		{name: "AES-128-GCM with the older OAEP", opts: samltest.Options{Email: me, EncryptTo: enc, Cipher: samltest.AES128GCM, KeyTransport: samltest.RSAOAEP1}},
		{name: "unsigned assertion in a signed response", opts: samltest.Options{Email: me, EncryptTo: enc, Sign: samltest.SignResponse}},
		{name: "AES-CBC in a signed response", opts: samltest.Options{Email: me, EncryptTo: enc, Cipher: samltest.AES256CBC, KeyTransport: samltest.RSAOAEP1, Sign: samltest.SignBoth}},
		{name: "a plain signed assertion still works", opts: samltest.Options{Email: me}},

		// padding oracles: unauthenticated CBC and PKCS #1 v1.5 are never decrypted
		{name: "AES-CBC, only the assertion inside is signed", opts: samltest.Options{Email: me, EncryptTo: enc, Cipher: samltest.AES256CBC}, wantErr: "needs a signed response"},
		{name: "RSA PKCS1 v1.5 key transport", opts: samltest.Options{Email: me, EncryptTo: enc, KeyTransport: samltest.RSAPKCS15}, wantErr: "algorithm"},
		{name: "RSA PKCS1 v1.5 in a signed response", opts: samltest.Options{Email: me, EncryptTo: enc, KeyTransport: samltest.RSAPKCS15, Sign: samltest.SignBoth}, wantErr: "algorithm"},
		{name: "3DES in a signed response", opts: samltest.Options{Email: me, EncryptTo: enc, Cipher: samltest.TripleDES, Sign: samltest.SignBoth}, wantErr: "algorithm"},

		// encryption proves nothing about the sender: the key is public
		{name: "encrypted but unsigned", opts: samltest.Options{Email: evil, EncryptTo: enc, Sign: samltest.SignNone}, wantErr: "unsigned"},
		{name: "encrypted, signed by another key", opts: samltest.Options{Email: evil, EncryptTo: enc, Sign: samltest.SignAssertionOtherKey}, wantErr: "untrusted"},
		{name: "XSW inside: copied signature", opts: samltest.Options{Email: me, EvilEmail: evil, EncryptTo: enc, Wrap: samltest.WrapReplace}, wantErr: "x"},
		{name: "XSW inside: genuine assertion nested", opts: samltest.Options{Email: me, EvilEmail: evil, EncryptTo: enc, Wrap: samltest.WrapNested}, wantErr: "x"},
		{name: "XSW plain: genuine assertion nested", opts: samltest.Options{Email: me, EvilEmail: evil, Wrap: samltest.WrapNested}, wantErr: "x"},
		{name: "two encrypted assertions, one unsigned", opts: samltest.Options{Email: me, EvilEmail: evil, EncryptTo: enc, Wrap: samltest.WrapPrependUnsigned}, wantErr: "x"},
		{name: "encrypted assertion added to a signed response", opts: samltest.Options{Email: me, EvilEmail: evil, EncryptTo: enc, Sign: samltest.SignResponse, Wrap: samltest.WrapAppendAfterSign}, wantErr: "x"},

		// the checks of the assertion hold inside the encryption too
		{name: "wrong audience inside", opts: samltest.Options{Email: me, EncryptTo: enc, Audience: "https://other.test"}, wantErr: "audience"},
		{name: "answers another request", opts: samltest.Options{Email: me, EncryptTo: enc, InResponseTo: "id-other"}, wantErr: "in response"},

		{name: "encrypted to the signing key", opts: samltest.Options{Email: me, EncryptTo: sig}, wantErr: "decrypt"},
		{name: "encrypted to a stranger's key", opts: samltest.Options{Email: me, EncryptTo: idp.OtherCert}, wantErr: "decrypt"},
		{name: "the connection does not take encrypted assertions", opts: samltest.Options{Email: me, EncryptTo: enc}, off: true, wantErr: "not turned on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := encConn(idp, keys)
			if tc.off {
				c.Config["encryptedAssertions"] = false
			}

			id, err := complete(c, encNonce, idp.Response(t, begin(t, idp, c, encNonce), tc.opts))

			if tc.wantErr == "" {
				if err != nil || id.Email != me {
					t.Fatalf("expected %s: %+v %v", me, id, err)
				}

				return
			}

			e, ok := AsError(err)
			if !ok || e.Code != "invalid_token" || id != nil {
				t.Fatalf("expected invalid_token, got %+v %v", id, err)
			}

			if tc.wantErr != "x" && !strings.Contains(e.Message, tc.wantErr) {
				t.Fatalf("expected the reason to mention %q: %v", tc.wantErr, err)
			}
		})
	}
}

// A changed ciphertext, whatever breaks, gives one answer.
func TestSAMLDecryptionFailuresLookTheSame(t *testing.T) {
	idp := samltest.New(t)
	keys := mustKeys(t, nil, SAMLKeysCreate)
	c := encConn(idp, keys)
	opts := samltest.Options{Email: "a@example.org", EncryptTo: certOf(t, keys[0].Encryption.Cert)}

	seen := map[string]bool{}

	for _, which := range []int{1, 2} { // the wrapped key, then the data
		raw, _ := base64.StdEncoding.DecodeString(idp.Response(t, begin(t, idp, c, encNonce), opts))
		parts := strings.Split(string(raw), "CipherValue>")

		if len(parts) != 5 {
			t.Fatalf("unexpected document: %d parts", len(parts))
		}

		at := 2*which - 1
		flip := "A"
		if parts[at][20] == 'A' {
			flip = "B"
		}

		parts[at] = parts[at][:20] + flip + parts[at][21:]

		_, err := complete(c, encNonce, base64.StdEncoding.EncodeToString([]byte(strings.Join(parts, "CipherValue>"))))
		e, ok := AsError(err)

		if !ok {
			t.Fatalf("expected a refusal: %v", err)
		}

		seen[e.Code+e.Message] = true
	}

	if len(seen) != 1 {
		t.Fatalf("the answers differ: %v", seen)
	}
}

func TestSAMLEncryptionKeyRotation(t *testing.T) {
	idp := samltest.New(t)
	first := mustKeys(t, nil, SAMLKeysCreate)
	rotating := mustKeys(t, first, SAMLKeysRotate)
	active := mustKeys(t, rotating, SAMLKeysActivate)
	retired := mustKeys(t, active, SAMLKeysRetire)

	oldCert, newCert := first[0].Encryption.Cert, findSPKey(rotating, SPKeyNext).Encryption.Cert

	for _, tc := range []struct {
		name           string
		keys           []spKey
		published      string
		oldOK, newerOK bool
	}{
		{"before", first, b64s(oldCert), true, false},
		{"rotating", rotating, b64s(oldCert, newCert), true, true},
		{"activated", active, b64s(newCert), true, true},
		{"retired", retired, b64s(newCert), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := encConn(idp, tc.keys)

			if got, _ := metadataCerts(t, c, "encryption"); strings.Join(got, ",") != tc.published {
				t.Fatalf("unexpected encryption certificates in the metadata: %d", len(got))
			}

			for i, der := range [][]byte{oldCert, newCert} {
				want := []bool{tc.oldOK, tc.newerOK}[i]

				_, err := complete(c, encNonce, idp.Response(t, begin(t, idp, c, encNonce),
					samltest.Options{Email: "a@example.org", EncryptTo: certOf(t, der)}))
				if (err == nil) != want {
					t.Fatalf("certificate %d: accepted=%v, want %v (%v)", i, err == nil, want, err)
				}
			}
		})
	}
}

func TestSAMLMetadataEncryptionIsOptIn(t *testing.T) {
	idp := samltest.New(t)
	c := encConn(idp, mustKeys(t, nil, SAMLKeysCreate))

	raw, err := SAMLServiceProviderMetadata(c, testCallback)
	if err != nil {
		t.Fatal(err)
	}

	if s := string(raw); !strings.Contains(s, "aes256-gcm") || strings.Contains(s, "-cbc") || strings.Contains(s, "rsa-1_5") {
		t.Fatalf("the metadata must offer GCM only:\n%s", s)
	}

	c.Config["encryptedAssertions"] = false

	if got, _ := metadataCerts(t, c, "encryption"); len(got) != 0 {
		t.Fatal("no encryption key may be published when the option is off")
	}
}

func TestSAMLRequireEncryptedAssertions(t *testing.T) {
	idp := samltest.New(t)
	keys := mustKeys(t, nil, SAMLKeysCreate)
	enc := certOf(t, keys[0].Encryption.Cert)

	c := encConn(idp, keys)
	c.Config["requireEncryptedAssertions"] = true

	for _, tc := range []struct {
		name string
		opts samltest.Options
		ok   bool
	}{
		{"encrypted", samltest.Options{EncryptTo: enc}, true},
		{"plain, signed", samltest.Options{}, false},
		{"plain in a signed response", samltest.Options{Sign: samltest.SignBoth}, false},
	} {
		tc.opts.Email = "a@example.org"

		_, err := complete(c, encNonce, idp.Response(t, begin(t, idp, c, encNonce), tc.opts))
		if (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "not encrypted")) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	c.Config["encryptedAssertions"] = false
	if err := (samlProvider{}).Validate(c); err == nil {
		t.Error("requiring what is not accepted would refuse everybody")
	}
}

// countingDecrypter counts how often a cipher is really used.
type countingDecrypter struct {
	xmlenc.Decrypter
	n *atomic.Int32
}

func (d countingDecrypter) Decrypt(key interface{}, el *etree.Element) ([]byte, error) {
	d.n.Add(1)

	return d.Decrypter.Decrypt(key, el)
}

// Neither the content key nor the content of an unauthenticated CBC assertion
// is touched. (Not parallel: the registry of the library is global.)
func TestSAMLUnsignedCBCIsNotDecrypted(t *testing.T) {
	var used atomic.Int32

	for _, d := range []xmlenc.Decrypter{xmlenc.AES256CBC, xmlenc.OAEP()} {
		xmlenc.RegisterDecrypter(countingDecrypter{d, &used})
		t.Cleanup(func() { xmlenc.RegisterDecrypter(d) })
	}

	idp := samltest.New(t)
	keys := mustKeys(t, nil, SAMLKeysCreate)
	c := encConn(idp, keys)
	opts := samltest.Options{Email: "a@example.org", EncryptTo: certOf(t, keys[0].Encryption.Cert), Cipher: samltest.AES256CBC, KeyTransport: samltest.RSAOAEP1}

	if _, err := complete(c, encNonce, idp.Response(t, begin(t, idp, c, encNonce), opts)); err == nil || used.Load() != 0 {
		t.Fatalf("refused before anything is decrypted: %v, %d uses", err, used.Load())
	}

	opts.Sign = samltest.SignBoth

	if _, err := complete(c, encNonce, idp.Response(t, begin(t, idp, c, encNonce), opts)); err != nil || used.Load() < 2 {
		t.Fatalf("the counter must see a real decryption: %v, %d uses", err, used.Load())
	}
}
