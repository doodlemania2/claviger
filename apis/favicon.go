package apis

import (
	"strings"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local: the Claviger favicon, served by the binary at stable root paths
// (browsers and crawlers ask for /favicon.ico directly) and linked from every
// page the server renders itself.
//
//	GET /favicon.svg           the brand mark on its tile (brand/logo/favicon.svg)
//	GET /favicon.ico           16 and 32 px
//	GET /apple-touch-icon.png  180 px
//
// The files are embedded from hosted_assets/. The routes are exact patterns, so
// they take precedence over a "/{path...}" static fallback (--publicDir): the
// icons of the binary win over a pb_public/favicon.ico. The pages link them with
// a content hash, so a long-lived copy is immutable.

type faviconFile struct {
	name, contentType string
	body              string
}

var faviconFiles = func() []faviconFile {
	files := []faviconFile{
		{name: "favicon.svg", contentType: "image/svg+xml"},
		{name: "favicon.ico", contentType: "image/x-icon"},
		{name: "apple-touch-icon.png", contentType: "image/png"},
	}

	for i := range files {
		raw, err := hostedAssetsFS.ReadFile("hosted_assets/" + files[i].name)
		if err != nil {
			panic("apis: favicon " + files[i].name + ": " + err.Error())
		}

		files[i].body = string(raw)
	}

	return files
}()

func faviconURL(name string) string {
	for _, f := range faviconFiles {
		if f.name == name {
			return "/" + name + "?v=" + AssetHash(f.body)
		}
	}

	panic("apis: faviconURL: unknown file " + name)
}

// FaviconMarker stands in for the icon links in a page source; WithFavicon
// replaces it (before the source is parsed as a template, which drops comments).
const FaviconMarker = "<!--claviger-favicon-->\n"

// WithFavicon puts the icon links where the page source has FaviconMarker.
func WithFavicon(src string) string {
	return strings.ReplaceAll(src, FaviconMarker, FaviconLinks+"\n")
}

// FaviconLinks are the <link> tags every hosted page carries in its <head>.
var FaviconLinks = `<link rel="icon" type="image/svg+xml" href="` + faviconURL("favicon.svg") + `">
<link rel="icon" sizes="32x32" href="` + faviconURL("favicon.ico") + `">
<link rel="apple-touch-icon" href="` + faviconURL("apple-touch-icon.png") + `">`

func bindFavicon(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Id:       "__clvFavicon__",
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			for _, f := range faviconFiles {
				hash := AssetHash(f.body)

				se.Router.GET("/"+f.name, func(e *core.RequestEvent) error {
					h := e.Response.Header()
					h.Set("Content-Type", f.contentType)
					h.Set("Cache-Control", AssetCacheControl(e.Request.URL.Query().Get("v"), hash))
					h.Set("X-Content-Type-Options", "nosniff")

					_, err := e.Response.Write([]byte(f.body))

					return err
				})
			}

			return se.Next()
		},
	})
}
