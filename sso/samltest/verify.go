package samltest

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
)

const sigAlgRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

// VerifyRedirectSignature checks the HTTP-Redirect binding signature of an
// AuthnRequest the way an identity provider does (saml-bindings 3.4.4.1): over
// the raw SAMLRequest, RelayState and SigAlg parameters, in that order. Only
// RSA-SHA256 is accepted (what Microsoft Entra ID accepts).
func VerifyRedirectSignature(location string, cert *x509.Certificate) error {
	u, err := url.Parse(location)
	if err != nil {
		return err
	}

	raw := map[string]string{}

	for _, part := range strings.Split(u.RawQuery, "&") {
		k, v, _ := strings.Cut(part, "=")
		raw[k] = v
	}

	if raw["Signature"] == "" {
		return errors.New("the request is not signed")
	}

	if alg, _ := url.QueryUnescape(raw["SigAlg"]); alg != sigAlgRSASHA256 {
		return errors.New("unexpected signature algorithm " + alg)
	}

	enc, err := url.QueryUnescape(raw["Signature"])
	if err != nil {
		return err
	}

	sig, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return err
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("not an RSA certificate")
	}

	sum := sha256.Sum256([]byte("SAMLRequest=" + raw["SAMLRequest"] + "&RelayState=" + raw["RelayState"] + "&SigAlg=" + raw["SigAlg"]))

	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
}
