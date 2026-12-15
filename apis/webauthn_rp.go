package apis

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Fork-local (TDP-1076): per-collection WebAuthn relying party.
//
// A collection may set webauthn.rpId so its passkeys are bound to the
// property's own domain (fedhome.app) instead of the instance default. The
// ceremonies still run on the Claviger host, whose origin stays the only one
// the server accepts; browsers allow that through the RP ID domain's
// /.well-known/webauthn related-origins document (docs/passkey-domains.md).
//
// The instance default (WEBAUTHN_RP_ID, else the AppURL host) is unchanged.

// webauthnRPCacheMaxEntries bounds the relying-party cache. Keys come from
// superuser-set collection RP IDs, so the cap is only a safety net.
const webauthnRPCacheMaxEntries = 128

// webauthnRPCache holds one *webauthn.WebAuthn per (app name, RP ID, origins).
type webauthnRPCache struct {
	mu      sync.Mutex
	entries map[string]*webauthn.WebAuthn
}

func (c *webauthnRPCache) get(key string) *webauthn.WebAuthn {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.entries[key]
}

func (c *webauthnRPCache) put(key string, wa *webauthn.WebAuthn) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= webauthnRPCacheMaxEntries {
		c.entries = map[string]*webauthn.WebAuthn{}
	}
	c.entries[key] = wa
}

func webauthnRPCacheOf(app core.App) *webauthnRPCache {
	return app.Store().GetOrSet(webauthnRPCacheKey, func() any {
		return &webauthnRPCache{entries: map[string]*webauthn.WebAuthn{}}
	}).(*webauthnRPCache)
}

// webauthnAppURL parses and validates Settings.Meta.AppURL for WebAuthn use.
//
// Hardenings (audit H4): AppURL is required and must carry scheme + host;
// non-https is rejected except for loopback hosts so local development works.
func webauthnAppURL(app core.App) (*url.URL, error) {
	appURL := app.Settings().Meta.AppURL
	if appURL == "" {
		return nil, errors.New("application URL is not configured (Settings.Meta.AppURL)")
	}

	parsed, err := url.Parse(appURL)
	if err != nil {
		return nil, fmt.Errorf("invalid application URL: %w", err)
	}
	if parsed.Host == "" {
		return nil, errors.New("application URL must include a host")
	}

	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("application URL must include a hostname")
	}

	if parsed.Scheme != "https" {
		if !isLocalWebAuthnHost(host) {
			return nil, fmt.Errorf("application URL must use https for WebAuthn (got %q)", parsed.Scheme)
		}
		if parsed.Scheme != "http" {
			return nil, fmt.Errorf("application URL scheme %q is not supported for WebAuthn", parsed.Scheme)
		}
	}

	return parsed, nil
}

// instanceDefaultRPID is the RP ID of a collection without its own: the
// WEBAUTHN_RP_ID override, else the AppURL host.
func instanceDefaultRPID(app core.App) (string, error) {
	parsed, err := webauthnAppURL(app)
	if err != nil {
		return "", err
	}

	return instanceRPIDFor(parsed), nil
}

func instanceRPIDFor(appURL *url.URL) string {
	if envRPID := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ID")); envRPID != "" {
		return envRPID
	}

	return appURL.Hostname()
}

// EffectiveRPID returns the RP ID the collection's passkeys are bound to: its
// own webauthn.rpId when set, else the instance default. A nil collection means
// the instance default.
func EffectiveRPID(app core.App, collection *core.Collection) (string, error) {
	if collection != nil && collection.WebAuthn.RPID != "" {
		return collection.WebAuthn.RPID, nil
	}

	return instanceDefaultRPID(app)
}

// parseWebAuthnRPOrigin validates one WEBAUTHN_RP_ORIGINS entry and returns it
// as scheme://host[:port].
func parseWebAuthnRPOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: missing host", raw)
	}

	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: missing hostname", raw)
	}

	if err := checkWebAuthnRPOriginScheme(u, host); err != nil {
		return "", err
	}

	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: path is not allowed", raw)
	}
	if u.RawQuery != "" {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: query is not allowed", raw)
	}
	if u.Fragment != "" {
		return "", fmt.Errorf("invalid WebAuthn RP origin %q: fragment is not allowed", raw)
	}

	return u.Scheme + "://" + u.Host, nil
}

// checkWebAuthnRPOriginScheme allows https, and plain http only on loopback.
func checkWebAuthnRPOriginScheme(u *url.URL, host string) error {
	if u.Scheme == "https" {
		return nil
	}
	if !isLocalWebAuthnHost(host) {
		return fmt.Errorf("WebAuthn RP origin must use https (got %q)", u.Scheme)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("WebAuthn RP origin scheme %q is not supported", u.Scheme)
	}

	return nil
}

// webauthnRPOrigins returns the origins the server accepts: the AppURL origin
// (scheme://host[:port] only, so no path or fragment leaks into the check) or
// the WEBAUTHN_RP_ORIGINS override.
func webauthnRPOrigins(appURL *url.URL) ([]string, error) {
	envOrigins := os.Getenv("WEBAUTHN_RP_ORIGINS")
	if envOrigins == "" {
		return []string{appURL.Scheme + "://" + appURL.Host}, nil
	}

	origins := make([]string, 0, 4)
	for _, raw := range strings.Split(envOrigins, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}

		origin, err := parseWebAuthnRPOrigin(raw)
		if err != nil {
			return nil, err
		}
		origins = append(origins, origin)
	}

	if len(origins) == 0 {
		return nil, errors.New("WEBAUTHN_RP_ORIGINS does not contain any valid origins")
	}

	return origins, nil
}

// logWebAuthnRPMismatch reports an origin that is not the RP ID or a subdomain
// of it. For the instance default that is a probable misconfiguration (warn);
// for a collection RP ID it is the whole point of related origin requests
// (debug).
func logWebAuthnRPMismatch(app core.App, rpID string, origins []string, fromCollection bool) {
	rpIDLower := strings.ToLower(rpID)

	for _, origin := range origins {
		originURL, err := url.Parse(origin)
		if err != nil {
			continue
		}

		host := strings.ToLower(originURL.Hostname())
		if host == rpIDLower || strings.HasSuffix(host, "."+rpIDLower) {
			continue
		}

		if fromCollection {
			app.Logger().Debug("webauthn_rp_related_origin", "rpId", rpID, "origin", origin)
		} else {
			app.Logger().Warn("webauthn_rp_config_mismatch", "rpId", rpID, "origin", origin)
		}
	}
}

// checkWebAuthnRPID refuses an IP address as RP ID. The spec calls for a valid
// domain string and browsers reject an IP outright; go-webauthn only enforces
// it from v0.18.0, so check it here to give an actionable error independent of
// the library version.
func checkWebAuthnRPID(rpID string) error {
	if net.ParseIP(rpID) != nil {
		return fmt.Errorf(
			"WebAuthn RP-ID must be a domain, not an IP address (got %q); "+
				"use http://localhost:<port> as the application URL, or set WEBAUTHN_RP_ID to a domain",
			rpID,
		)
	}

	return nil
}

// initWebAuthnFor returns the relying party for the collection (nil: the
// instance default), built from EffectiveRPID with the AppURL origin (or the
// WEBAUTHN_RP_ORIGINS override) as the accepted origin.
//
// Instances are cached on app.Store, one per (app name, RP ID, origins), so
// collections with different RP IDs in one process neither thrash nor mix.
func initWebAuthnFor(app core.App, collection *core.Collection) (*webauthn.WebAuthn, error) {
	appURL, err := webauthnAppURL(app)
	if err != nil {
		return nil, err
	}

	origins, err := webauthnRPOrigins(appURL)
	if err != nil {
		return nil, err
	}

	rpID := instanceRPIDFor(appURL)
	fromCollection := collection != nil && collection.WebAuthn.RPID != ""
	if fromCollection {
		rpID = collection.WebAuthn.RPID
	}

	if err := checkWebAuthnRPID(rpID); err != nil {
		return nil, err
	}

	appName := app.Settings().Meta.AppName
	cacheKey := appName + "\x00" + rpID + "\x00" + strings.Join(origins, "\x00")

	cache := webauthnRPCacheOf(app)
	if wa := cache.get(cacheKey); wa != nil {
		return wa, nil
	}

	logWebAuthnRPMismatch(app, rpID, origins, fromCollection)

	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: appName,
		RPID:          rpID,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, err
	}
	cache.put(cacheKey, wa)

	return wa, nil
}

// -------------------------------------------------------------------
// Credentials and the RP they belong to
// -------------------------------------------------------------------

// webauthnRPScope tells which stored credentials a collection can use.
type webauthnRPScope struct {
	effective string // the collection's RP ID
	instance  string // the instance default, which a legacy (empty) rpId means
}

func newWebAuthnRPScope(app core.App, collection *core.Collection) (webauthnRPScope, error) {
	instance, err := instanceDefaultRPID(app)
	if err != nil {
		return webauthnRPScope{}, err
	}

	effective := instance
	if collection != nil && collection.WebAuthn.RPID != "" {
		effective = collection.WebAuthn.RPID
	}

	return webauthnRPScope{effective: effective, instance: instance}, nil
}

// resolve returns the RP ID a stored credential belongs to (empty: legacy, the
// instance default).
func (s webauthnRPScope) resolve(row *core.Record) string {
	if rp := row.GetString("rpId"); rp != "" {
		return rp
	}

	return s.instance
}

// usable reports whether the stored credential can sign in under the collection.
func (s webauthnRPScope) usable(row *core.Record) bool {
	return s.resolve(row) == s.effective
}

// loadWebAuthnCredentialRows returns every credential row of the record in the
// collection with the RP scope used to judge them.
func loadWebAuthnCredentialRows(app core.App, collection *core.Collection, record *core.Record) ([]*core.Record, webauthnRPScope, error) {
	scope, err := newWebAuthnRPScope(app, collection)
	if err != nil {
		return nil, scope, err
	}

	rows, err := app.FindAllRecords(
		core.CollectionNameWebAuthnCredentials,
		dbx.HashExp{
			"collectionRef": record.Collection().Id,
			"recordRef":     record.Id,
		},
	)

	return rows, scope, err
}

// loadUserCredentialsFor loads the record's credentials that are usable under
// the collection's RP ID, and how many credentials the record has in total
// (usable or not), so callers can tell "no passkey" from "only passkeys of
// another RP".
func loadUserCredentialsFor(app core.App, collection *core.Collection, record *core.Record) ([]webauthn.Credential, int, error) {
	rows, scope, err := loadWebAuthnCredentialRows(app, collection, record)
	if err != nil {
		return nil, 0, err
	}

	credentials := make([]webauthn.Credential, 0, len(rows))
	for _, r := range rows {
		if !scope.usable(r) {
			continue
		}

		cred, err := (&core.WebAuthnCredential{Record: r}).ToWebAuthnCredential()
		if err != nil {
			// audit L1: a credential row failing to decode means the row is
			// corrupt or the on-disk format has drifted -- log it instead of
			// silently dropping the credential.
			app.Logger().Warn("webauthn_credential_decode_failed",
				"credentialRecordId", r.Id,
				"recordRef", record.Id,
				"collectionRef", record.Collection().Id,
				"error", err,
			)
			continue
		}
		credentials = append(credentials, cred)
	}

	return credentials, len(rows), nil
}

// countUsablePasskeys counts the record's passkeys that can sign in under the
// collection's RP ID.
func countUsablePasskeys(app core.App, collection *core.Collection, record *core.Record) (int, error) {
	rows, scope, err := loadWebAuthnCredentialRows(app, collection, record)
	if err != nil {
		return 0, err
	}

	n := 0
	for _, r := range rows {
		if scope.usable(r) {
			n++
		}
	}

	return n, nil
}

// newWebAuthnCredentialRow builds the row for a freshly registered credential,
// stamped with the RP ID it was registered under (permanent: it is hashed into
// the credential). A collection without its own webauthn.rpId leaves the stamp
// empty, meaning "the instance default", so such credentials keep following the
// instance default exactly as they did before this option existed.
func newWebAuthnCredentialRow(app core.App, collection *core.Collection, record *core.Record, rpID string, cred *webauthn.Credential, name string) *core.WebAuthnCredential {
	wc := core.NewWebAuthnCredential(app)
	wc.SetCollectionRef(collection.Id)
	wc.SetRecordRef(record.Id)
	if collection.WebAuthn.RPID != "" {
		wc.SetRPId(rpID)
	}
	wc.FromWebAuthnCredential(*cred)
	if name != "" {
		wc.SetName(name)
	}

	return wc
}
