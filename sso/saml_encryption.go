package sso

import (
	"crypto/rsa"
	"errors"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
)

// Encrypted assertions (config "encryptedAssertions").
//
// Encryption says nothing about who sent an assertion: the key to encrypt to is
// in the public metadata. So every rule for a plain assertion holds for an
// encrypted one: it must be signed by the identity provider's pinned key, either
// itself (checked on the decrypted element) or through the response around it.
//
// What may be decrypted at all is limited, because a service provider that
// decrypts what nobody signed can be used as a decryption oracle:
//
//   - AES-GCM (authenticated) is always accepted.
//   - AES-CBC is decrypted only when the Response around it is signed and that
//     signature was checked first (SAML errata E93).
//   - 3DES and RSA PKCS #1 v1.5 are never accepted: the library does not
//     register them, and TestSAMLEncryptedAssertion holds it to that.
//
// "requireEncryptedAssertions" refuses a plain assertion, signed or not. Without
// it the two are accepted side by side, which a provider needs while it is being
// switched over.
//
// The browser gets one answer (invalid_token) for every failure.

var errNotEncrypted = errors.New("the assertion is not encrypted, and this connection requires it")

func (s *samlSettings) readKeyOptions(c *Connection) {
	s.SignRequests, _ = c.Config["signRequests"].(bool)
	s.EncryptedAssertions, _ = c.Config["encryptedAssertions"].(bool)
	s.RequireEncrypted, _ = c.Config["requireEncryptedAssertions"].(bool)
}

func parseSAMLResponse(sp *saml.ServiceProvider, s samlSettings, raw []byte, request string) (*saml.Assertion, error) {
	if s.RequireEncrypted {
		if err := checkOnlyEncrypted(raw); err != nil {
			return nil, err
		}
	}

	return sp.ParseXMLResponse(raw, []string{request}, sp.AcsURL)
}

// checkOnlyEncrypted refuses a document with a plain Assertion element
// anywhere, whatever its namespace: what is verified later can then only have
// come out of an encrypted one.
func checkOnlyEncrypted(raw []byte) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return saml.ErrMalformedMessage
	}

	open := doc.ChildElements()
	for len(open) > 0 {
		el := open[0]
		if el.Tag == "Assertion" {
			return errNotEncrypted
		}

		open = append(open[1:], el.ChildElements()...)
	}

	return nil
}

// decryptWithSPKeys gives sp the keys that open an encrypted assertion: the
// active one, and during a rotation the next and the previous one. The signing
// key never decrypts.
func decryptWithSPKeys(sp *saml.ServiceProvider, c *Connection) error {
	active, keys, err := c.activeSPKey()
	if err != nil {
		return err
	}

	if sp.EncryptionKey, err = active.Encryption.rsa(); err != nil {
		return err
	}

	sp.DecryptionKeys = []*rsa.PrivateKey{}

	for _, k := range keys {
		if k.State == SPKeyActive {
			continue
		}

		key, err := k.Encryption.rsa()
		if err != nil {
			return err
		}

		sp.DecryptionKeys = append(sp.DecryptionKeys, key)
	}

	return nil
}

// encryptionDescriptor offers GCM and OAEP only.
func encryptionDescriptor(der []byte) saml.KeyDescriptor {
	d := keyDescriptor("encryption", der)
	d.EncryptionMethods = []saml.EncryptionMethod{
		{Algorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm"},
		{Algorithm: "http://www.w3.org/2009/xmlenc11#aes128-gcm"},
		{Algorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"},
	}

	return d
}

// decryptionFailure names, for the audit log, why an encrypted assertion was
// not opened ("" when the failure is something else). The names depend only on
// the settings and on the algorithms the document names, never on what the
// ciphertext decrypted to.
func decryptionFailure(sp *saml.ServiceProvider, err error) string {
	var alg xmlenc.ErrAlgorithmNotImplemented

	switch {
	case errors.Is(err, saml.ErrDecryptionFailed) && sp.EncryptionKey == nil:
		return "the assertion is encrypted, and encrypted assertions are not turned on"
	case errors.Is(err, errNotEncrypted):
		return errNotEncrypted.Error()
	case errors.As(err, &alg):
		return "encryption algorithm not accepted"
	case errors.Is(err, saml.ErrDecryptionFailed):
		return "could not decrypt the assertion"
	}

	return ""
}
