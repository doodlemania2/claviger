package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"time"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/security"
)

// The service provider keys of a SAML connection: one generation holds a
// signing pair (AuthnRequests) and a separate encryption pair (encrypted
// assertions), each with a self-signed certificate, which only carries the
// public key. They are stored in _ssoConnections.samlKeys, sealed like the
// client secret (core.SetSSOSecret), and never leave the server.
//
// A rotation has three steps, so that there is no moment at which the two
// sides disagree:
//
//	rotate    a new generation is made and published NEXT TO the active one;
//	          requests are still signed with the active key
//	activate  the new generation signs, and assertions are to be encrypted to
//	          it; the old signing certificate stays published and the old key
//	          still decrypts
//	retire    the old generation is deleted
//
// Until it is retired there is a way back, for an identity provider that did
// not take the new certificate after all:
//
//	reactivate  the old generation signs again, and the new one waits (next)
const (
	SPKeyActive   = "active"
	SPKeyNext     = "next"
	SPKeyPrevious = "previous"

	SAMLKeysCreate     = "create"
	SAMLKeysRotate     = "rotate"
	SAMLKeysActivate   = "activate"
	SAMLKeysRetire     = "retire"
	SAMLKeysReactivate = "reactivate"

	spKeyBits = 3072
	// The identity provider pins the certificate; its expiry protects nothing
	// and an unnoticed one is an outage. Rotate on your own schedule.
	spCertYears = 10
)

type spKeyPair struct {
	Cert []byte `json:"cert"` // DER
	Key  []byte `json:"key"`  // PKCS #8 DER
}

type spKey struct {
	ID         string    `json:"id"`
	State      string    `json:"state"`
	Created    time.Time `json:"created"`
	Signing    spKeyPair `json:"signing"`
	Encryption spKeyPair `json:"encryption"`
}

func (p spKeyPair) rsa() (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(p.Key)
	if err != nil {
		return nil, errors.New("the stored service provider key is not readable")
	}

	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the stored service provider key is not an RSA key")
	}

	return key, nil
}

func newSPKeyPair(name string, usage x509.KeyUsage) (spKeyPair, error) {
	key, err := rsa.GenerateKey(rand.Reader, spKeyBits)
	if err != nil {
		return spKeyPair{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return spKeyPair{}, err
	}

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(spCertYears, 0, 0), KeyUsage: usage,
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return spKeyPair{}, err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return spKeyPair{}, err
	}

	return spKeyPair{Cert: cert, Key: der}, nil
}

func newSPKey(connectionId string) (*spKey, error) {
	sig, err := newSPKeyPair("Claviger SAML signing "+connectionId, x509.KeyUsageDigitalSignature)
	if err != nil {
		return nil, err
	}

	enc, err := newSPKeyPair("Claviger SAML encryption "+connectionId, x509.KeyUsageKeyEncipherment)
	if err != nil {
		return nil, err
	}

	return &spKey{ID: security.RandomString(12), Created: time.Now().UTC().Truncate(time.Second), Signing: sig, Encryption: enc}, nil
}

func findSPKey(keys []spKey, state string) *spKey {
	for i := range keys {
		if keys[i].State == state {
			return &keys[i]
		}
	}

	return nil
}

// withState returns a copy of k in another state.
func withState(k *spKey, state string) spKey {
	out := *k
	out.State = state

	return out
}

// applySPKeyOp returns the key set after op, leaving keys untouched. fresh is
// the new generation of a create or rotate.
func applySPKeyOp(keys []spKey, op string, fresh *spKey) ([]spKey, error) {
	active, next, previous := findSPKey(keys, SPKeyActive), findSPKey(keys, SPKeyNext), findSPKey(keys, SPKeyPrevious)

	if err := checkSPKeyOp(op, len(keys), active != nil, next != nil, previous != nil); err != nil {
		return nil, err
	}

	switch op {
	case SAMLKeysCreate:
		return []spKey{withState(fresh, SPKeyActive)}, nil
	case SAMLKeysRotate:
		return []spKey{*active, withState(fresh, SPKeyNext)}, nil
	case SAMLKeysActivate:
		return []spKey{withState(next, SPKeyActive), withState(active, SPKeyPrevious)}, nil
	case SAMLKeysReactivate:
		return []spKey{withState(previous, SPKeyActive), withState(active, SPKeyNext)}, nil
	default: // retire
		return []spKey{*active}, nil
	}
}

// checkSPKeyOp refuses a step that is out of order.
func checkSPKeyOp(op string, n int, active, next, previous bool) error {
	refuse := map[string]struct {
		when bool
		msg  string
	}{
		SAMLKeysCreate:     {active, "The connection already has keys; rotate them."},
		SAMLKeysRotate:     {!active || n != 1, "Create the keys first, or finish the rotation in progress (activate, then retire)."},
		SAMLKeysActivate:   {!active || !next, "There is no new key to activate; rotate first."},
		SAMLKeysRetire:     {!active || !previous, "There is no previous key to retire."},
		SAMLKeysReactivate: {!active || !previous, "There is no previous key to go back to."},
	}

	r, ok := refuse[op]
	if !ok {
		return newErr(http.StatusBadRequest, "invalid_action", "The action is create, rotate, activate, reactivate or retire.")
	}

	if r.when {
		return newErr(http.StatusConflict, "saml_keys_state", r.msg)
	}

	return nil
}

func openSPKeys(app core.App, stored string) ([]spKey, error) {
	if stored == "" {
		return nil, nil
	}

	raw, err := core.OpenSSOSecret(app, stored)
	if err != nil {
		app.Logger().Error("The SAML keys of a connection cannot be opened", "error", err.Error())

		return nil, newErr(http.StatusConflict, "saml_keys_locked",
			"The keys of this connection cannot be opened: the server's settings encryption key is missing, or is not the one they were encrypted with.").asFault(true)
	}

	var keys []spKey
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		return nil, errors.New("the stored service provider keys are not readable")
	}

	return keys, nil
}

func setSPKeys(app core.App, rec *core.Record, keys []spKey) error {
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}

	stored, err := core.SetSSOSecret(app, string(raw))
	if err != nil {
		return err
	}

	rec.Set("samlKeys", stored)

	return nil
}

// SPCertificate and SPKeyInfo are the public view of the keys.
type SPCertificate struct {
	Certificate string    `json:"certificate"` // PEM
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the DER
	NotAfter    time.Time `json:"notAfter"`
}

type SPKeyInfo struct {
	ID         string        `json:"id"`
	State      string        `json:"state"`
	Created    time.Time     `json:"created"`
	Signing    SPCertificate `json:"signing"`
	Encryption SPCertificate `json:"encryption"`
}

func publicCert(p spKeyPair) SPCertificate {
	sum := sha256.Sum256(p.Cert)
	out := SPCertificate{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Cert})),
		Fingerprint: hex.EncodeToString(sum[:]),
	}

	if c, err := x509.ParseCertificate(p.Cert); err == nil {
		out.NotAfter = c.NotAfter
	}

	return out
}

func publicSPKeys(keys []spKey) []SPKeyInfo {
	out := make([]SPKeyInfo, 0, len(keys))
	for _, k := range keys {
		out = append(out, SPKeyInfo{
			ID: k.ID, State: k.State, Created: k.Created,
			Signing: publicCert(k.Signing), Encryption: publicCert(k.Encryption),
		})
	}

	return out
}

// SAMLKeys lists the certificates of a connection's keys.
func SAMLKeys(app core.App, rec *core.Record) ([]SPKeyInfo, error) {
	keys, err := openSPKeys(app, rec.GetString("samlKeys"))
	if err != nil {
		return nil, err
	}

	return publicSPKeys(keys), nil
}

// ChangeSAMLKeys runs one step of the key life cycle and returns the result.
func ChangeSAMLKeys(app core.App, ctx context.Context, connectionId, op string) ([]SPKeyInfo, error) {
	var fresh *spKey

	// made outside the transaction: it takes a while, and a body may run again
	if op == SAMLKeysCreate || op == SAMLKeysRotate {
		if err := checkNewKeysSealed(app); err != nil {
			return nil, err
		}

		k, err := newSPKey(connectionId)
		if err != nil {
			return nil, err
		}

		fresh = k
	}

	var out []spKey

	err := app.RunInTransaction(func(tx core.App) (err error) {
		out, err = changeSPKeys(tx, ctx, connectionId, op, fresh)

		return err
	})
	if err != nil {
		return nil, err
	}

	return publicSPKeys(out), nil
}

func changeSPKeys(tx core.App, ctx context.Context, connectionId, op string, fresh *spKey) ([]spKey, error) {
	rec, err := tx.FindRecordById(core.CollectionNameSSOConnections, connectionId)
	if err != nil {
		return nil, err
	}

	if rec.GetString("type") != typeSAML {
		return nil, newErr(http.StatusBadRequest, "invalid_connection", "Only a SAML connection has keys.")
	}

	keys, err := openSPKeys(tx, rec.GetString("samlKeys"))
	if err != nil {
		return nil, err
	}

	out, err := applySPKeyOp(keys, op, fresh)
	if err != nil {
		return nil, err
	}

	if err := setSPKeys(tx, rec, out); err != nil {
		return nil, err
	}

	if err := tx.WithContext(ctx).Save(rec); err != nil {
		return nil, err
	}

	return out, core.WriteSSOAudit(tx, ctx, core.AuditActionSSOSAMLKeys, core.CollectionNameSSOConnections, rec.Id, map[string]any{
		"orgId": rec.GetString("org"), "op": op, "active": findSPKey(out, SPKeyActive).ID,
	})
}

// EnsureSAMLKeys gives an unsaved change of a connection that signs its
// requests or takes encrypted assertions its first keys, when it has none.
func EnsureSAMLKeys(app core.App, rec *core.Record, c *Connection) error {
	if err := checkSAMLSealing(app, rec, c); err != nil {
		return err
	}

	if c.Type != typeSAML || rec.GetString("samlKeys") != "" {
		return nil
	}

	if s := samlConfig(c); !s.SignRequests && !s.EncryptedAssertions {
		return nil
	}

	if err := checkNewKeysSealed(app); err != nil {
		return err
	}

	id := c.Id
	if id == "" {
		id = c.Name
	}

	k, err := newSPKey(id)
	if err != nil {
		return err
	}

	keys, err := applySPKeyOp(nil, SAMLKeysCreate, k)
	if err != nil {
		return err
	}

	return setSPKeys(app, rec, keys)
}

// loadSPKeys reads the keys of a loaded connection. They are opened only when a
// SAML message needs them, so a key problem cannot affect the domain routing.
func (c *Connection) loadSPKeys() ([]spKey, error) {
	if c.spKeys == nil {
		return nil, nil
	}

	return c.spKeys()
}

func (c *Connection) activeSPKey() (*spKey, []spKey, error) {
	keys, err := c.loadSPKeys()
	if err != nil {
		return nil, nil, err
	}

	k := findSPKey(keys, SPKeyActive)
	if k == nil {
		return nil, nil, newErr(http.StatusConflict, "saml_keys_missing", "This connection has no service provider key.").asFault(true)
	}

	return k, keys, nil
}
