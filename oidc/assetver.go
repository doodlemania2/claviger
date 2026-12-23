package oidc

import (
	"html/template"
	"strings"

	"github.com/doodlemania2/claviger/apis"
)

// assetBodies are the embedded scripts and styles of the hosted pages, keyed by
// the file name under mountPath+"/assets/". Pages reference them with a
// "?v=<content hash>" query (see apis.AssetHash), so a CDN with a long edge TTL
// cannot serve an old script with new markup after an upgrade.
var assetBodies = map[string]string{
	"oidc.css":    oidcCSS,
	"chooser.css": chooserCSS,
	"login.js":    loginJSServed,
	"consent.js":  consentJS,
	"chooser.js":  chooserJS,
	"device.js":   deviceJS,
}

// loginJSServed is login.js as served: it imports the passkeys client by its
// versioned URL, so a release that changes both cannot pair new with old.
var loginJSServed = strings.Replace(loginJS+signupJS+smsConsentJS+keepJS, `from "/api/passkeys-client.js"`, `from "`+apis.PasskeysClientURL()+`"`, 1)

var assetHashes = func() map[string]string {
	m := make(map[string]string, len(assetBodies))
	for name, body := range assetBodies {
		m[name] = apis.AssetHash(body)
	}

	return m
}()

// assetURL is the versioned URL of an embedded asset. An unknown name is a
// programming error: it would silently lose the versioning.
func assetURL(name string) string {
	hash, ok := assetHashes[name]
	if !ok {
		panic("oidc: assetURL: unknown asset " + name)
	}

	return mountPath + "/assets/" + name + "?v=" + hash
}

// assetContentType is the Content-Type of an embedded asset, by extension.
func assetContentType(name string) string {
	if strings.HasSuffix(name, ".css") {
		return "text/css; charset=utf-8"
	}

	return "application/javascript; charset=utf-8"
}

var assetFuncs = template.FuncMap{"assetURL": assetURL}
