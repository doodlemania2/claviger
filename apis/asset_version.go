package apis

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fork-local: the hosted pages' scripts and styles are embedded in the binary,
// so a short hash of their content is a perfect cache key. A page references
// "<asset>?v=<hash>"; a request whose v matches the current hash may be cached
// for a year, any other request keeps the short TTL. A CDN with a longer edge
// TTL therefore cannot pair a new page with an old script after an upgrade.

const (
	assetCacheShort     = "public, max-age=300"
	assetCacheImmutable = "public, max-age=31536000, immutable"
	// A v that names other content (an old replica during a rollout answering a
	// new page, or a stale link) must not be cached under that URL at all.
	assetCacheNone = "no-store"
)

// AssetHash returns the first 12 hex characters of the sha256 of body.
func AssetHash(body string) string {
	sum := sha256.Sum256([]byte(body))

	return hex.EncodeToString(sum[:])[:12]
}

// AssetCacheControl returns the Cache-Control of an asset request: the short
// TTL without a version, immutable when the version is the current hash, and
// no-store for any other version.
func AssetCacheControl(requestedVersion, currentHash string) string {
	switch requestedVersion {
	case "":
		return assetCacheShort
	case currentHash:
		return assetCacheImmutable
	default:
		return assetCacheNone
	}
}

var passkeysClientHash = AssetHash(passkeysClientJS)

// PasskeysClientURL is the versioned URL of the passkeys client module, for
// hosted pages that import it (the bare URL keeps working for other apps).
func PasskeysClientURL() string {
	return "/api/passkeys-client.js?v=" + passkeysClientHash
}

// accountPagesCSSURL is the versioned URL of the hosted account pages' styles.
func accountPagesCSSURL() string {
	return "/api/account-pages.css?v=" + AssetHash(accountPagesCSS)
}
