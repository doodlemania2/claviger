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
)

// AssetHash returns the first 12 hex characters of the sha256 of body.
func AssetHash(body string) string {
	sum := sha256.Sum256([]byte(body))

	return hex.EncodeToString(sum[:])[:12]
}

// AssetCacheControl returns the Cache-Control of an asset request: immutable
// when the requested version is the current hash, the short TTL otherwise.
func AssetCacheControl(requestedVersion, currentHash string) string {
	if requestedVersion != "" && requestedVersion == currentHash {
		return assetCacheImmutable
	}

	return assetCacheShort
}
