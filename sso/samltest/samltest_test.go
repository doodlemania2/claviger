package samltest_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/doodlemania2/claviger/sso/samltest"
)

var request = &samltest.Request{ID: "id-1", ACS: "https://app.example.org/acs", Issuer: "https://app.example.org/sp"}

func parseResponse(t *testing.T, b64 string) *etree.Element {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}

	return doc.Root()
}

func verify(cert *x509.Certificate, el *etree.Element) error {
	_, err := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}).Validate(el)

	return err
}

func TestSignedResponseVerifiesOnlyWithTheRightKeyAndContent(t *testing.T) {
	idp := samltest.New(t)

	for _, tc := range []struct {
		name  string
		sign  int
		cert  *x509.Certificate
		spoil bool
		ok    bool
	}{
		{name: "signed assertion", sign: samltest.SignAssertion, cert: idp.Cert, ok: true},
		{name: "signed response", sign: samltest.SignResponse, cert: idp.Cert, ok: true},
		{name: "another key, trusted cert", sign: samltest.SignAssertionOtherKey, cert: idp.Cert},
		{name: "another key, its own cert", sign: samltest.SignAssertionOtherKey, cert: idp.OtherCert, ok: true},
		{name: "tampered after signing", sign: samltest.SignAssertion, cert: idp.Cert, spoil: true},
		{name: "unsigned", sign: samltest.SignNone, cert: idp.Cert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			el := parseResponse(t, idp.Response(t, request, samltest.Options{Email: "a@example.org", Sign: tc.sign}))
			if tc.sign != samltest.SignResponse {
				el = el.SelectElement("Assertion")
			}

			if tc.spoil {
				el.FindElement(".//NameID").SetText("b@example.org")
			}

			if err := verify(tc.cert, el); (err == nil) != tc.ok {
				t.Fatalf("verify: %v, want accepted %v", err, tc.ok)
			}
		})
	}
}

func TestEncryptedAssertionOpensOnlyWithTheRecipientKey(t *testing.T) {
	idp := samltest.New(t)
	recipient := samltest.New(t) // only for a second RSA key pair

	for _, cipher := range []string{samltest.AES256GCM, samltest.AES128GCM, samltest.AES256CBC} {
		t.Run(cipher, func(t *testing.T) {
			resp := parseResponse(t, idp.Response(t, request, samltest.Options{
				Email: "a@example.org", EncryptTo: recipient.Cert, Cipher: cipher, KeyTransport: samltest.RSAOAEP1,
			}))

			if resp.SelectElement("Assertion") != nil {
				t.Fatal("the plain assertion is still there")
			}

			data := resp.SelectElement("EncryptedAssertion").SelectElement("EncryptedData")
			if got := data.SelectElement("EncryptionMethod").SelectAttrValue("Algorithm", ""); got != cipher {
				t.Fatalf("cipher %q, want %q", got, cipher)
			}

			open := func(key *rsa.PrivateKey) ([]byte, error) {
				return xmlenc.Decrypt(key, data.Copy())
			}

			if _, err := open(recipient.OtherKey); err == nil {
				t.Fatal("another key opened it")
			}

			plain, err := open(recipient.Key)
			if err != nil {
				t.Fatal(err)
			}

			doc := etree.NewDocument()
			if err := doc.ReadFromBytes(plain); err != nil {
				t.Fatal(err)
			}

			if err := verify(idp.Cert, doc.Root()); err != nil {
				t.Fatalf("the decrypted assertion keeps its signature: %v", err)
			}
		})
	}
}

// The deliberately bad choice is produced as asked, so the service provider's
// refusal of it is tested against a real document.
func TestEncryptedAssertionCanUseAnAlgorithmThatIsNotAccepted(t *testing.T) {
	idp := samltest.New(t)

	resp := parseResponse(t, idp.Response(t, request, samltest.Options{
		Email: "a@example.org", EncryptTo: idp.Cert, Cipher: samltest.TripleDES,
	}))

	data := resp.SelectElement("EncryptedAssertion").SelectElement("EncryptedData")
	if got := data.SelectElement("EncryptionMethod").SelectAttrValue("Algorithm", ""); got != samltest.TripleDES {
		t.Fatalf("cipher %q", got)
	}

	if _, err := xmlenc.Decrypt(idp.Key, data); err == nil {
		t.Fatal("3DES was decrypted")
	}
}

// A real service provider builds the request, so parsing and verifying it is a
// round trip and not a reading of our own output.
func TestRedirectRequestRoundTripAndTamperedSignature(t *testing.T) {
	idp := samltest.New(t)
	sp := samltest.New(t)

	acs, _ := url.Parse("https://app.example.org/acs")
	meta, _ := url.Parse("https://app.example.org/sp")
	provider := saml.ServiceProvider{Key: sp.Key, Certificate: sp.Cert, AcsURL: *acs, MetadataURL: *meta,
		SignatureMethod: dsig.RSASHA256SignatureMethod, IDPMetadata: &saml.EntityDescriptor{}}

	req, err := provider.MakeAuthenticationRequest(idp.SSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}

	u, err := req.Redirect("state one", &provider)
	if err != nil {
		t.Fatal(err)
	}

	location := u.String()

	got, err := idp.ParseRedirect(location)
	if err != nil {
		t.Fatal(err)
	}

	if got.ID != req.ID || got.ACS != acs.String() || got.Issuer != meta.String() || got.RelayState != "state one" {
		t.Fatalf("parsed %+v", got)
	}

	if err := samltest.VerifyRedirectSignature(location, sp.Cert); err != nil {
		t.Fatalf("the signed request: %v", err)
	}

	unsigned, _, _ := strings.Cut(location, "&SigAlg=")

	for name, c := range map[string]struct {
		location string
		cert     *x509.Certificate
	}{
		"changed relay state": {strings.Replace(location, "RelayState=state+one", "RelayState=state+two", 1), sp.Cert},
		"another certificate": {location, sp.OtherCert},
		"unsigned":            {unsigned, sp.Cert},
		"another algorithm":   {strings.Replace(location, "rsa-sha256", "rsa-sha1", 1), sp.Cert},
		"not base64":          {location + "%21", sp.Cert},
	} {
		if err := samltest.VerifyRedirectSignature(c.location, c.cert); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := idp.ParseRedirect("https://elsewhere.example.org/sso?SAMLRequest=x"); err == nil {
		t.Error("a redirect to another provider was parsed")
	}
}
