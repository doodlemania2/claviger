package oidc

import (
	"html/template"

	"github.com/doodlemania2/claviger/apis"
)

// assetBodies are the embedded scripts and styles of the hosted pages, keyed by
// the file name under mountPath+"/assets/". Pages reference them with a
// "?v=<content hash>" query (see apis.AssetHash), so a CDN with a long edge TTL
// cannot serve an old script with new markup after an upgrade.
var assetBodies = map[string]string{
	"oidc.css":    oidcCSS,
	"chooser.css": chooserCSS,
	"login.js":    loginJS,
	"consent.js":  consentJS,
	"chooser.js":  chooserJS,
	"device.js":   deviceJS,
}

var assetHashes = func() map[string]string {
	m := make(map[string]string, len(assetBodies))
	for name, body := range assetBodies {
		m[name] = apis.AssetHash(body)
	}

	return m
}()

// assetURL is the versioned URL of an embedded asset.
func assetURL(name string) string {
	return mountPath + "/assets/" + name + "?v=" + assetHashes[name]
}

var assetFuncs = template.FuncMap{"assetURL": assetURL}
