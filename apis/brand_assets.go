package apis

import (
	"path"
	"strings"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (#887): the brand of the pages the server renders itself.
//
//	GET /api/assets/brand.css            the colour tokens, the type and the three @font-face rules
//	GET /api/assets/fonts/{file}.woff2   Newsreader, Public Sans and JetBrains Mono (self-hosted, OFL)
//	GET /api/assets/fonts/LICENSE-*.txt  their licences
//
// Every hosted page links brand.css (WithFavicon puts the link next to the icon
// links), so the files follow the same rules as the favicon: embedded, served
// under the namespaced /api/assets path (the binary registers no root route),
// content-hashed so a long-lived copy is immutable. The font-src of each page's
// Content-Security-Policy is 'self'.

const brandFontsMount = faviconMount + "/fonts"

var brandFontNames = []string{
	"newsreader-latin.woff2", "public-sans-latin.woff2", "jetbrains-mono-latin.woff2",
	"LICENSE-Newsreader.txt", "LICENSE-PublicSans.txt", "LICENSE-JetBrainsMono.txt",
}

// brandFonts are the embedded font and licence files, keyed by file name.
var brandFonts = func() map[string]string {
	m := make(map[string]string, len(brandFontNames))

	for _, name := range brandFontNames {
		raw, err := hostedAssetsFS.ReadFile("hosted_assets/fonts/" + name)
		if err != nil {
			panic("apis: brand font " + name + ": " + err.Error())
		}

		m[name] = string(raw)
	}

	return m
}()

func brandFontURL(name string) string {
	body, ok := brandFonts[name]
	if !ok {
		panic("apis: brandFontURL: unknown file " + name)
	}

	return brandFontsMount + "/" + name + "?v=" + AssetHash(body)
}

// brandCSS is brand.css as served: each font URL carries the hash of its file.
var brandCSS = func() string {
	raw, err := hostedAssetsFS.ReadFile("hosted_assets/brand.css")
	if err != nil {
		panic("apis: brand.css: " + err.Error())
	}

	css := string(raw)

	for _, name := range brandFontNames {
		if strings.HasSuffix(name, ".woff2") {
			css = strings.ReplaceAll(css, brandFontsMount+"/"+name+`"`, brandFontURL(name)+`"`)
		}
	}

	return css
}()

var brandCSSHash = AssetHash(brandCSS)

func brandCSSURL() string { return faviconMount + "/brand.css?v=" + brandCSSHash }

// BrandLink is the stylesheet link every hosted page carries after its icon links.
func BrandLink() string { return `<link rel="stylesheet" href="` + brandCSSURL() + `">` }

func bindBrandAssets(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Id:       "__clvBrandAssets__",
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			serve := func(e *core.RequestEvent, contentType, body, hash string) error {
				h := e.Response.Header()
				h.Set("Content-Type", contentType)
				h.Set("Cache-Control", AssetCacheControl(e.Request.URL.Query().Get("v"), hash))
				h.Set("X-Content-Type-Options", "nosniff")

				_, err := e.Response.Write([]byte(body))

				return err
			}

			se.Router.GET(faviconMount+"/brand.css", func(e *core.RequestEvent) error {
				return serve(e, "text/css; charset=utf-8", brandCSS, brandCSSHash)
			})

			se.Router.GET(brandFontsMount+"/{file}", func(e *core.RequestEvent) error {
				name := path.Base(e.Request.PathValue("file"))

				body, ok := brandFonts[name]
				if !ok {
					return e.NotFoundError("", nil)
				}

				contentType := "font/woff2"
				if strings.HasSuffix(name, ".txt") {
					contentType = "text/plain; charset=utf-8"
				}

				return serve(e, contentType, body, AssetHash(body))
			})

			return se.Next()
		},
	})
}
