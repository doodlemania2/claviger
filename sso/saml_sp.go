package sso

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAMLMetadataPath is the path of a connection's SP metadata.
func SAMLMetadataPath(connectionId string) string {
	return "/api/sso/" + connectionId + "/saml/metadata"
}

const callbackSuffix = "/api/sso/callback"

func serviceProvider(c *Connection, s samlSettings, callbackURL string, idp *saml.EntityDescriptor) (*saml.ServiceProvider, error) {
	base, ok := strings.CutSuffix(callbackURL, callbackSuffix)
	if !ok {
		return nil, errors.New("unexpected callback URL")
	}

	metaURL, err := url.Parse(base + SAMLMetadataPath(c.Id))
	if err != nil {
		return nil, err
	}

	acs, err := url.Parse(callbackURL)
	if err != nil {
		return nil, err
	}

	sp := &saml.ServiceProvider{
		EntityID:    firstNonEmpty(s.SPEntityID, metaURL.String()),
		MetadataURL: *metaURL,
		AcsURL:      *acs,
		IDPMetadata: idp,
		// the response must answer an AuthnRequest of this flow
		AllowIDPInitiated:                false,
		AuthnNameIDFormat:                saml.EmailAddressNameIDFormat,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		MetadataOmitValidUntil:           true,
		RejectUnknownConditions:          true,
		RejectSHA1Signatures:             true,
		RejectExpiredIDPMetadata:         true,
		ReplayCache:                      replays,
		RequireSignedResponseForCBC:      true, // see saml_encryption.go
		HTTPClient:                       idpClient(),
	}

	return sp, nil
}

// SAMLServiceProviderMetadata renders the SP metadata a person gives to the
// identity provider: the entity id, the assertion consumer service and the certificates.
func SAMLServiceProviderMetadata(c *Connection, callbackURL string) ([]byte, error) {
	s := samlConfig(c)

	sp, err := serviceProvider(c, s, callbackURL, nil)
	if err != nil {
		return nil, err
	}

	md := sp.Metadata()

	if err := publishSPKeys(md, c, s); err != nil {
		return nil, err
	}

	out, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil, err
	}

	return append([]byte(xml.Header), out...), nil
}

func (samlProvider) Begin(ctx context.Context, c *Connection, in BeginInput) (*BeginOutput, error) {
	s := samlConfig(c)

	idp, err := idpDescriptor(ctx, s)
	if err != nil {
		return nil, err
	}

	sp, err := serviceProvider(c, s, in.CallbackURL, idp)
	if err != nil {
		return nil, err
	}

	if s.SignRequests {
		if err := signWithActiveKey(sp, c); err != nil {
			return nil, err
		}
	}

	req, err := sp.MakeAuthenticationRequest(ssoLocation(idp), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	// the request id is derived from the flow's nonce: the response must
	// answer THIS flow (InResponseTo), whichever browser carries it
	req.ID = requestID(in.Nonce)

	u, err := req.Redirect(in.State, sp)
	if err != nil {
		return nil, err
	}

	return &BeginOutput{RedirectURL: u.String()}, nil
}

func requestID(nonce string) string { return "id-" + nonce }

func checkSAMLOptions(c *Connection, s samlSettings) error {
	if s.Preset != "" {
		if _, ok := samlPresets[s.Preset]; !ok {
			return fmt.Errorf("unknown preset %q (okta, entra or google)", s.Preset)
		}
	}

	// "true" as a string would silently mean off
	for _, k := range []string{"signRequests", "encryptedAssertions", "requireEncryptedAssertions"} {
		if v, ok := c.Config[k]; ok && v != nil {
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("%s must be true or false", k)
			}
		}
	}

	if s.RequireEncrypted && !s.EncryptedAssertions {
		return errors.New("requireEncryptedAssertions needs encryptedAssertions")
	}

	return nil
}

// signWithActiveKey makes sp sign its requests. A connection that is set to
// sign and has no usable key fails: it never falls back to an unsigned request.
func signWithActiveKey(sp *saml.ServiceProvider, c *Connection) error {
	active, _, err := c.activeSPKey()
	if err != nil {
		return err
	}

	key, err := active.Signing.rsa()
	if err != nil {
		return err
	}

	cert, err := x509.ParseCertificate(active.Signing.Cert)
	if err != nil {
		return err
	}

	sp.Key, sp.Certificate = key, cert
	sp.SignatureMethod = dsig.RSASHA256SignatureMethod // the one Entra ID accepts

	return nil
}

// publishSPKeys puts the certificates into the metadata: the active one first,
// and during a rotation the other one after it. The old signing certificate is
// published until it is retired, because it may be reactivated; the old
// encryption certificate is not, because nobody should encrypt to it now. The signing certificate is
// published as soon as there is one, so it can be registered at the identity
// provider before signing is turned on.
func publishSPKeys(md *saml.EntityDescriptor, c *Connection, s samlSettings) error {
	keys, err := c.loadSPKeys()
	if err != nil {
		return err
	}

	d := &md.SPSSODescriptors[0]
	d.AuthnRequestsSigned = &s.SignRequests
	d.KeyDescriptors = nil

	for _, state := range []string{SPKeyActive, SPKeyNext, SPKeyPrevious} {
		if k := findSPKey(keys, state); k != nil {
			d.KeyDescriptors = append(d.KeyDescriptors, keyDescriptor("signing", k.Signing.Cert))
		}
	}

	if !s.EncryptedAssertions {
		return nil
	}

	for _, state := range []string{SPKeyActive, SPKeyNext} {
		if k := findSPKey(keys, state); k != nil {
			d.KeyDescriptors = append(d.KeyDescriptors, encryptionDescriptor(k.Encryption.Cert))
		}
	}

	return nil
}

func keyDescriptor(use string, der []byte) saml.KeyDescriptor {
	return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
		X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(der)}},
	}}}
}

// Notice is something an administrator should know about a connection. Code is
// stable, Message is in English.
type Notice struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// SAMLNotices compares the settings with what the identity provider's metadata
// asks for.
func SAMLNotices(ctx context.Context, c *Connection) []Notice {
	s := samlConfig(c)
	out := []Notice{}

	idp, err := idpDescriptor(ctx, s)
	if err != nil {
		return out
	}

	for _, d := range idp.IDPSSODescriptors {
		if d.WantAuthnRequestsSigned != nil && *d.WantAuthnRequestsSigned && !s.SignRequests {
			return append(out, Notice{"provider_wants_signed_requests",
				"The identity provider asks for signed requests. Turn on signRequests and give it the signing certificate."})
		}
	}

	return out
}
