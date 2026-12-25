package sso_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
	"github.com/doodlemania2/claviger/sso/samltest"
	"github.com/doodlemania2/claviger/tests"
)

// Keys that are missing or cannot be opened break every sign-in through the
// connection: the sign-in counters must see a fault, not a refusal.
func TestSAMLKeysUnusableIsAFault(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	col, err := app.FindCollectionByNameOrId(core.CollectionNameSSOConnections)
	if err != nil {
		t.Fatal(err)
	}

	provider, ok := sso.ProviderFor("saml")
	if !ok {
		t.Fatal("no SAML provider")
	}

	idp := samltest.New(t)

	for code, stored := range map[string]string{"saml_keys_missing": "", "saml_keys_locked": "sso:enc:v1:not-a-sealed-value"} {
		rec := core.NewRecord(col)
		rec.Id = "samlfaultconn01"
		rec.Load(map[string]any{
			"org": "samlfaultorg001", "type": "saml", "samlKeys": stored,
			"config": map[string]any{"metadataXml": string(idp.MetadataXML()), "encryptedAssertions": true},
		})

		c, err := sso.LoadConnection(app, rec)
		if err != nil {
			t.Fatal(err)
		}

		_, err = provider.Complete(context.Background(), c, sso.CompleteInput{
			CallbackURL: "https://app.test/api/sso/callback", Nonce: "nonce", Method: http.MethodPost,
			Form: url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte("<x/>"))}},
		})

		if e, ok := sso.AsError(err); !ok || e.Code != code || !e.IsFault() {
			t.Errorf("%s: want a fault, got %#v", code, err)
		}
	}
}
