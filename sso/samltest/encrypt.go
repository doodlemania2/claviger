package samltest

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

// The XML Encryption algorithms the tests ask for, good and bad.
const (
	AES128GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	AES256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	AES256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	TripleDES = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"

	RSAOAEP   = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	RSAOAEP1  = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	RSAPKCS15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
)

// addAssertions puts the assertions into the response, forged and encrypted as
// the options say. The last one is the genuine one.
func (i *IdP) addAssertions(t testing.TB, resp *etree.Element, req *Request, o Options, all []*etree.Element) {
	t.Helper()

	if o.Wrap == WrapReplace || o.Wrap == WrapNested {
		genuine := all[len(all)-1]
		sig := genuine.SelectElement("Signature").Copy()

		if o.Wrap == WrapNested {
			sig.CreateElement("ds:Object").AddChild(genuine)
		}

		evil := parseEl(t, i.assertionXML(req, o, o.EvilEmail, randID()))
		evil.InsertChildAt(1, sig)

		all = []*etree.Element{evil}
	}

	for _, a := range all {
		resp.AddChild(encrypted(t, o, a))
	}
}

// encrypted wraps the assertion in an EncryptedAssertion, when asked to.
// Anyone can do this: the certificate is in the public SP metadata.
func encrypted(t testing.TB, o Options, a *etree.Element) *etree.Element {
	t.Helper()

	if o.EncryptTo == nil {
		return a
	}

	doc := etree.NewDocument()
	doc.SetRoot(a.Copy())

	plain, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}

	enc := map[string]func() xmlenc.RSA{
		"": xmlenc.OAEP_SHA256, RSAOAEP: xmlenc.OAEP_SHA256, RSAOAEP1: xmlenc.OAEP, RSAPKCS15: xmlenc.PKCS1v15,
	}[o.KeyTransport]()
	enc.BlockCipher = map[string]xmlenc.BlockCipher{
		"": xmlenc.AES256GCM, AES256GCM: xmlenc.AES256GCM, AES128GCM: xmlenc.AES128GCM,
		AES256CBC: xmlenc.AES256CBC, TripleDES: xmlenc.TripleDES,
	}[o.Cipher]

	data, err := enc.Encrypt(o.EncryptTo, plain, nil)
	if err != nil {
		t.Fatal(err)
	}

	data.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")

	el := etree.NewElement("saml:EncryptedAssertion")
	el.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	el.AddChild(data)

	return el
}
