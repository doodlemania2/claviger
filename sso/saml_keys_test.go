package sso

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/doodlemania2/claviger/sso/samltest"
)

// spWithKeys gives a connection an SP key set in memory.
func spWithKeys(c *Connection, keys []spKey) *Connection {
	c.spKeys = func() ([]spKey, error) { return keys, nil }

	return c
}

func mustKeys(t *testing.T, keys []spKey, op string) []spKey {
	t.Helper()

	var fresh *spKey

	if op == SAMLKeysCreate || op == SAMLKeysRotate {
		k, err := newSPKey("conn1")
		if err != nil {
			t.Fatal(err)
		}

		fresh = k
	}

	out, err := applySPKeyOp(keys, op, fresh)
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}

	return out
}

func beginURL(t *testing.T, c *Connection) string {
	t.Helper()

	out, err := samlProvider{}.Begin(context.Background(), c, BeginInput{CallbackURL: testCallback, State: "s&t=1", Nonce: "nonce1234567890123456789012345678"})
	if err != nil {
		t.Fatal(err)
	}

	return out.RedirectURL
}

func certOf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()

	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// metadataCerts lists the certificates (base64 DER) the SP metadata publishes for a use.
func metadataCerts(t *testing.T, c *Connection, use string) (certs []string, signed bool) {
	t.Helper()

	raw, err := SAMLServiceProviderMetadata(c, testCallback)
	if err != nil {
		t.Fatal(err)
	}

	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err != nil {
		t.Fatal(err)
	}

	d := ed.SPSSODescriptors[0]
	for _, k := range d.KeyDescriptors {
		if k.Use == use {
			certs = append(certs, k.KeyInfo.X509Data.X509Certificates[0].Data)
		}
	}

	return certs, d.AuthnRequestsSigned != nil && *d.AuthnRequestsSigned
}

func b64s(ders ...[]byte) string {
	out := make([]string, 0, len(ders))
	for _, d := range ders {
		out = append(out, base64.StdEncoding.EncodeToString(d))
	}

	return strings.Join(out, ",")
}

func TestSAMLSignedAuthnRequest(t *testing.T) {
	idp := samltest.New(t)

	t.Run("off by default", func(t *testing.T) {
		if err := samltest.VerifyRedirectSignature(beginURL(t, samlConn(idp, nil)), idp.Cert); err == nil {
			t.Fatal("an unsigned request must stay unsigned")
		}
	})

	t.Run("signed with the active key, and rotation switches only on activate", func(t *testing.T) {
		c := samlConn(idp, map[string]any{"signRequests": true})

		first := mustKeys(t, nil, SAMLKeysCreate)
		spWithKeys(c, first)

		old := certOf(t, first[0].Signing.Cert)
		loc := beginURL(t, c)

		if err := samltest.VerifyRedirectSignature(loc, old); err != nil {
			t.Fatal(err)
		}

		if err := samltest.VerifyRedirectSignature(strings.Replace(loc, "RelayState=s", "RelayState=x", 1), old); err == nil {
			t.Fatal("the signature must cover the RelayState")
		}

		if certs, signed := metadataCerts(t, c, "signing"); !signed || strings.Join(certs, ",") != b64s(first[0].Signing.Cert) {
			t.Fatalf("the metadata must publish the signing certificate: %v %v", signed, certs)
		}

		rotating := mustKeys(t, first, SAMLKeysRotate)
		spWithKeys(c, rotating)

		next := findSPKey(rotating, SPKeyNext)
		if certs, _ := metadataCerts(t, c, "signing"); strings.Join(certs, ",") != b64s(first[0].Signing.Cert, next.Signing.Cert) {
			t.Fatalf("both certificates must be published during a rotation: %d", len(certs))
		}

		if err := samltest.VerifyRedirectSignature(beginURL(t, c), old); err != nil {
			t.Fatalf("before activation requests are signed with the old key: %v", err)
		}

		active := mustKeys(t, rotating, SAMLKeysActivate)
		spWithKeys(c, active)

		if err := samltest.VerifyRedirectSignature(beginURL(t, c), certOf(t, next.Signing.Cert)); err != nil {
			t.Fatalf("after activation requests are signed with the new key: %v", err)
		}

		if certs, _ := metadataCerts(t, c, "signing"); strings.Join(certs, ",") != b64s(next.Signing.Cert, first[0].Signing.Cert) {
			t.Fatalf("the old signing certificate is published until it is retired: %d", len(certs))
		}

		// the way back: an identity provider that did not take the new certificate
		back := mustKeys(t, active, "reactivate")
		spWithKeys(c, back)

		if err := samltest.VerifyRedirectSignature(beginURL(t, c), old); err != nil {
			t.Fatalf("after reactivation requests are signed with the old key again: %v", err)
		}

		if k := findSPKey(back, SPKeyNext); len(back) != 2 || k == nil || k.ID != next.ID {
			t.Fatal("the new key waits for another activate")
		}

		if again := mustKeys(t, back, SAMLKeysActivate); findSPKey(again, SPKeyActive).ID != next.ID {
			t.Fatal("and can be activated again")
		}

		if done := mustKeys(t, active, SAMLKeysRetire); len(done) != 1 || done[0].ID != next.ID {
			t.Fatalf("retire drops the previous key: %d", len(done))
		}
	})

	t.Run("signing without a key fails instead of sending an unsigned request", func(t *testing.T) {
		c := spWithKeys(samlConn(idp, map[string]any{"signRequests": true}), nil)

		if _, err := (samlProvider{}).Begin(context.Background(), c, BeginInput{CallbackURL: testCallback, State: "s", Nonce: "n"}); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestSPKeyOpsOutOfOrder(t *testing.T) {
	one := mustKeys(t, nil, SAMLKeysCreate)
	two := mustKeys(t, one, SAMLKeysRotate)
	three := mustKeys(t, two, SAMLKeysActivate)

	for _, tc := range []struct {
		name string
		keys []spKey
		op   string
	}{
		{"create twice", one, SAMLKeysCreate},
		{"rotate without a key", nil, SAMLKeysRotate},
		{"rotate during a rotation", two, SAMLKeysRotate},
		{"rotate before the previous key is retired", three, SAMLKeysRotate},
		{"activate without a next key", one, SAMLKeysActivate},
		{"retire without a previous key", two, SAMLKeysRetire},
		{"reactivate without a previous key", one, "reactivate"},
		{"reactivate during a rotation", two, "reactivate"},
		{"unknown", one, "nope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := applySPKeyOp(tc.keys, tc.op, &spKey{ID: "x"})
			if e, ok := AsError(err); !ok || (e.Status != 409 && e.Status != 400) {
				t.Fatalf("expected a refusal, got %v", err)
			}
		})
	}
}

func TestNewSPKeyCertificates(t *testing.T) {
	k, err := newSPKey("conn1")
	if err != nil {
		t.Fatal(err)
	}

	if string(k.Signing.Key) == string(k.Encryption.Key) {
		t.Fatal("signing and encryption use separate keys")
	}

	for name, p := range map[string]spKeyPair{"signing": k.Signing, "encryption": k.Encryption} {
		c := certOf(t, p.Cert)

		key, err := p.rsa()
		if err != nil || !key.PublicKey.Equal(c.PublicKey) || key.N.BitLen() < 3072 {
			t.Fatalf("%s: unusable pair: %v", name, err)
		}

		if c.NotAfter.Before(time.Now().AddDate(9, 0, 0)) {
			t.Fatalf("%s: expires too soon", name)
		}
	}

	info := publicSPKeys([]spKey{*k})
	if blk, _ := pem.Decode([]byte(info[0].Signing.Certificate)); blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatal("the public view carries the certificate as PEM")
	}
}

func TestSAMLValidateBooleans(t *testing.T) {
	idp := samltest.New(t)

	for _, k := range []string{"signRequests", "encryptedAssertions"} {
		if err := (samlProvider{}).Validate(samlConn(idp, map[string]any{k: "true"})); err == nil {
			t.Errorf("%s: a string must be refused, not read as off", k)
		}

		if err := (samlProvider{}).Validate(samlConn(idp, map[string]any{k: true})); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}
