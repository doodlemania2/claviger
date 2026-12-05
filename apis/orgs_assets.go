package apis

import (
	"regexp"
	"strings"
)

// Fork-local: the /orgs/assets files as served, with content-hash versioning
// (see AssetHash). Module scripts import auth.js and the passkeys client, so
// those import specifiers are rewritten to versioned URLs before a script is
// hashed: the hash covers the exact bytes served, and a change to a leaf
// changes every module that imports it.

const orgsAssetsPrefix = orgsPagesMount + "/assets/"

var orgsAssetRefRe = regexp.MustCompile(`/orgs/assets/([A-Za-z0-9_-]+\.(?:js|css))`)

// orgsAssetBodies are the embedded files as served, keyed by file name.
var orgsAssetBodies, orgsAssetHashes = buildOrgsAssets()

func buildOrgsAssets() (map[string]string, map[string]string) {
	entries, err := orgsPagesFS.ReadDir("orgs_pages")
	if err != nil {
		panic("apis: orgs assets: " + err.Error())
	}

	raw := map[string]string{}

	for _, ent := range entries {
		b, err := orgsPagesFS.ReadFile("orgs_pages/" + ent.Name())
		if err != nil {
			panic("apis: orgs asset " + ent.Name() + ": " + err.Error())
		}

		raw[ent.Name()] = rewritePasskeysClientImport(string(b))
	}

	bodies := map[string]string{}
	hashes := map[string]string{}

	// Leaf first: auth.js imports only the passkeys client (already rewritten);
	// every other module imports auth.js.
	bodies["auth.js"] = raw["auth.js"]
	hashes["auth.js"] = AssetHash(raw["auth.js"])

	for name, body := range raw {
		if name == "auth.js" {
			continue
		}

		body = strings.ReplaceAll(body, `from "`+orgsAssetsPrefix+`auth.js"`, `from "`+orgsAssetsPrefix+`auth.js?v=`+hashes["auth.js"]+`"`)
		bodies[name] = body
		hashes[name] = AssetHash(body)
	}

	return bodies, hashes
}

// orgsAssetURL is the versioned URL of an /orgs/assets file.
func orgsAssetURL(name string) string {
	hash, ok := orgsAssetHashes[name]
	if !ok {
		panic("apis: orgsAssetURL: unknown asset " + name)
	}

	return orgsAssetsPrefix + name + "?v=" + hash
}

// versionOrgsAssetRefs rewrites every /orgs/assets/<file> reference of a page
// template source to its versioned URL.
func versionOrgsAssetRefs(src string) string {
	return orgsAssetRefRe.ReplaceAllStringFunc(src, func(m string) string {
		return orgsAssetURL(strings.TrimPrefix(m, orgsAssetsPrefix))
	})
}
