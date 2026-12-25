package sso

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso/samltest"
)

func wantCode(t *testing.T, err error, code string, fault bool) {
	t.Helper()

	e, ok := AsError(err)
	if !ok || e.Code != code || e.IsFault() != fault {
		t.Fatalf("want %s (fault %v), got %#v", code, fault, err)
	}
}

func TestNeverOwnerDemotesOnlyTheOwnerRole(t *testing.T) {
	for in, want := range map[string]string{
		core.OrgRoleOwner:  core.OrgRoleAdmin,
		core.OrgRoleAdmin:  core.OrgRoleAdmin,
		core.OrgRoleMember: core.OrgRoleMember,
		"":                 "",
	} {
		if got := neverOwner(in); got != want {
			t.Errorf("neverOwner(%q) = %q, want %q", in, got, want)
		}
	}
}

// A provider answer that names nobody is refused before anything is read.
func TestProvisionLoginRefusesAnIncompleteIdentity(t *testing.T) {
	for name, tc := range map[string]struct {
		id   *Identity
		code string
	}{
		"no identity":   {nil, "invalid_response"},
		"no subject":    {&Identity{Email: "a@example.org"}, "invalid_response"},
		"no address":    {&Identity{Subject: "s"}, "no_email"},
		"not a mailbox": {&Identity{Subject: "s", Email: "nobody"}, "no_email"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ProvisionLogin(nil, context.Background(), "192.0.2.1", &Connection{}, tc.id)
			wantCode(t, err, tc.code, true)
		})
	}
}

func TestSAMLIdentityWithoutANameIDIsAFault(t *testing.T) {
	for name, a := range map[string]*saml.Assertion{
		"no subject": {},
		"no name id": {Subject: &saml.Subject{}},
		"blank":      {Subject: &saml.Subject{NameID: &saml.NameID{Value: "  "}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := samlIdentity(samlSettings{}, a)
			wantCode(t, err, "invalid_response", true)
		})
	}
}

func TestStoredSPKeyThatCannotBeUsedSaysSoWithoutItsBytes(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		key  []byte
		want string
	}{
		"garbage":   {[]byte("supersecretbytes"), "not readable"},
		"not RSA":   {ecDER, "not an RSA key"},
		"no key":    {nil, "not readable"},
		"truncated": {ecDER[:10], "not readable"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := spKeyPair{Key: tc.key}.rsa()
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "supersecret") {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func brokenSPKeys(err error) func() ([]spKey, error) {
	return func() ([]spKey, error) { return nil, err }
}

// keySet is one active and one next generation; mutate breaks a part of it.
func keySet(t *testing.T, mutate func(active, next *spKey)) []spKey {
	t.Helper()

	a, err := newSPKey("c")
	if err != nil {
		t.Fatal(err)
	}

	n, err := newSPKey("c")
	if err != nil {
		t.Fatal(err)
	}

	active, next := withState(a, SPKeyActive), withState(n, SPKeyNext)
	mutate(&active, &next)

	return []spKey{active, next}
}

// A connection that is set to sign and to take encrypted assertions never falls
// back to doing without when a part of its keys is unusable.
func TestSAMLUnusableKeyPartsFailClosed(t *testing.T) {
	idp := samltest.New(t)
	boom := errors.New("cannot open")

	for name, tc := range map[string]struct {
		keys    func() ([]spKey, error)
		sign    bool
		encrypt bool
	}{
		"keys cannot be opened": {brokenSPKeys(boom), true, true},
		"signing key": {func() ([]spKey, error) {
			return keySet(t, func(a, _ *spKey) { a.Signing.Key = []byte("x") }), nil
		}, true, false},
		"signing certificate": {func() ([]spKey, error) {
			return keySet(t, func(a, _ *spKey) { a.Signing.Cert = []byte("x") }), nil
		}, true, false},
		"active decryption key": {func() ([]spKey, error) {
			return keySet(t, func(a, _ *spKey) { a.Encryption.Key = []byte("x") }), nil
		}, false, true},
		"next decryption key": {func() ([]spKey, error) {
			return keySet(t, func(_, n *spKey) { n.Encryption.Key = []byte("x") }), nil
		}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := samlConn(idp, nil)
			c.spKeys = tc.keys
			sp := &saml.ServiceProvider{}

			if tc.sign {
				if err := signWithActiveKey(sp, c); err == nil {
					t.Error("signing went on with an unusable key")
				}
			}

			if tc.encrypt {
				if err := decryptWithSPKeys(sp, c); err == nil {
					t.Error("decryption was set up with an unusable key")
				}
			}
		})
	}
}

func TestSAMLBeginAndMetadataRefuseWhatTheyCannotBuild(t *testing.T) {
	idp := samltest.New(t)
	ctx := context.Background()
	boom := errors.New("cannot open")

	begin := func(c *Connection, callback string) error {
		out, err := samlProvider{}.Begin(ctx, c, BeginInput{CallbackURL: callback, State: "s", Nonce: "n"})
		if err == nil && out.RedirectURL != "" {
			return nil
		}

		return err
	}

	if err := begin(samlConn(idp, nil), testCallback); err != nil {
		t.Fatalf("the control request: %v", err)
	}

	bad := &Connection{Id: "conn1", Type: "saml", Config: map[string]any{"metadataXml": "<nope"}}
	if err := begin(bad, testCallback); err == nil {
		t.Error("unreadable identity provider metadata was used")
	}

	if err := begin(samlConn(idp, nil), "https://app.example.org/elsewhere"); err == nil {
		t.Error("a callback that is not ours was used")
	}

	signing := samlConn(idp, map[string]any{"signRequests": true})
	signing.spKeys = brokenSPKeys(boom)

	if err := begin(signing, testCallback); !errors.Is(err, boom) {
		t.Errorf("a request that had to be signed: %v", err)
	}

	for name, callback := range map[string]string{
		"not the callback path":   "https://app.example.org/elsewhere",
		"a callback with control": "https://app\x7f.example.org/api/sso/callback",
	} {
		if _, err := SAMLServiceProviderMetadata(samlConn(idp, nil), callback); err == nil {
			t.Errorf("metadata for %s", name)
		}
	}

	locked := samlConn(idp, nil)
	locked.spKeys = brokenSPKeys(boom)

	if _, err := SAMLServiceProviderMetadata(locked, testCallback); !errors.Is(err, boom) {
		t.Errorf("metadata without the certificates: %v", err)
	}
}

func TestSAMLNoticesSayNothingWithoutReadableMetadata(t *testing.T) {
	c := &Connection{Id: "conn1", Type: "saml", Config: map[string]any{"metadataXml": "<nope"}}

	if got := SAMLNotices(context.Background(), c); got == nil || len(got) != 0 {
		t.Fatalf("got %#v", got)
	}
}

func TestSAMLRequiredEncryptionRefusesAMalformedDocument(t *testing.T) {
	err := checkOnlyEncrypted([]byte("<Response><unclosed>"))
	if !errors.Is(err, saml.ErrMalformedMessage) {
		t.Fatalf("got %v", err)
	}
}

// The token endpoint answers nothing a person can be signed in with.
func TestOIDCTokenEndpointWithoutAUsableAnswer(t *testing.T) {
	t.Setenv(AllowPrivateNetworksEnv, "true")

	for name, tc := range map[string]struct {
		status int
		body   string
		code   string
		fault  bool
	}{
		"not JSON, server error": {http.StatusInternalServerError, "<html>secret-page</html>", "provider_failed", true},
		"not JSON, client error": {http.StatusBadRequest, "<html>secret-page</html>", "provider_failed", false},
		"no id token":            {http.StatusOK, `{"access_token":"a"}`, "invalid_response", true},
		"an enormous id token": {http.StatusOK, `{"id_token":"` + strings.Repeat("a", maxIDTokenSize+1) + `"}`,
			"invalid_response", true},
	} {
		t.Run(name, func(t *testing.T) {
			var issuer string

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				if r.URL.Path == oidcDiscoPath {
					_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","authorization_endpoint":"` + issuer + `/a",` +
						`"token_endpoint":"` + issuer + `/t","jwks_uri":"` + issuer + `/k"}`))

					return
				}

				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			issuer = srv.URL

			id, err := oidcProvider{}.Complete(context.Background(),
				&Connection{Issuer: issuer, ClientID: "c", ClientSecret: "client-secret-value"},
				CompleteInput{CallbackURL: testCallback, Query: url.Values{"code": {"abc"}}})

			if id != nil {
				t.Fatalf("signed in: %+v", id)
			}

			wantCode(t, err, tc.code, tc.fault)

			if msg := err.Error(); strings.Contains(msg, "client-secret-value") || strings.Contains(msg, "secret-page") {
				t.Errorf("the error repeats what it must not: %s", msg)
			}
		})
	}
}
