package apis

import (
	"html/template"
	"net/http"
	"regexp"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// bindPasskeysPage registers the self-service WebAuthn / passkey routes:
//
//   - GET /api/passkeys-client.js  → reusable ES module helper for other apps.
//   - GET /passkeys                → minimal self-service HTML page powered by the helper.
//
// The page lets end-users sign in with a registered passkey and, once signed in,
// register or remove their own passkeys. The collection name defaults to "users"
// and can be overridden via the "?collection=" query string.
//
// Other apps embed the helper directly:
//
//	import PocketBase from 'pocketbase'
//	import { withPasskeys } from 'https://auth.example.com/api/passkeys-client.js'
//	const pb = withPasskeys(new PocketBase('https://auth.example.com'))
//	await pb.collection('users').authWithPasskey('alice@example.com')
//	await pb.collection('users').authWithPasskeyAutofill(abortSignal) // conditional UI, no identity
//	await pb.collection('users').stepUpPasskey() // fresh passkey assertion for gated actions
//	await pb.collection('users').registerPasskey('My MacBook')
//	await pb.collection('users').listPasskeys()
//	await pb.collection('users').renamePasskey(id, 'New name')
//	await pb.collection('users').deletePasskey(id)
func bindPasskeysPage(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			se.Router.GET("/api/passkeys-client.js", func(e *core.RequestEvent) error {
				e.Response.Header().Set("Content-Type", "application/javascript; charset=utf-8")
				e.Response.Header().Set("Cache-Control", AssetCacheControl(e.Request.URL.Query().Get("v"), passkeysClientHash))
				e.Response.Header().Set("Access-Control-Allow-Origin", "*")
				e.Response.WriteHeader(http.StatusOK)
				_, err := e.Response.Write([]byte(passkeysClientJS))
				return err
			})

			se.Router.GET("/passkeys", func(e *core.RequestEvent) error {
				header := e.Response.Header()
				header.Set("Content-Type", "text/html; charset=utf-8")
				header.Set("Cache-Control", "no-cache")
				header.Set("Content-Security-Policy", passkeysPageCSP(e.App.Settings().Captcha))
				e.Response.WriteHeader(http.StatusOK)
				_, err := e.Response.Write([]byte(renderPasskeysPage(NewPageText(e, ""))))
				return err
			})

			return se.Next()
		},
	})
}

// passkeysPageCSP returns the page Content-Security-Policy. It is tight by
// default; only when a captcha is configured AND at least one action requires
// it does it open the chosen provider's domains (and only those) for scripts,
// frames, XHR and styles, so an install without captcha is unchanged.
func passkeysPageCSP(cfg core.CaptchaConfig) string {
	var src captchaCSPSources
	if len(cfg.Required()) > 0 {
		src = captchaSourcesFor(cfg.Provider)
	}

	// audit M6, tightened for #83: the page script and style are files
	// (/passkeys/assets/), so neither 'unsafe-inline' is needed. The data
	// block with the page messages is type application/json, not script.
	// img-src includes data: for the favicon.
	csp := "default-src 'self'; " +
		"script-src 'self'" + src.script + "; " +
		"style-src 'self'" + src.style + "; " +
		"font-src 'self'; " +
		"img-src 'self' data:; " +
		"connect-src 'self'" + src.connect + "; "

	if src.frame != "" {
		csp += "frame-src 'self'" + src.frame + "; "
	}

	return csp + "frame-ancestors 'self'; " +
		"base-uri 'self'; " +
		"form-action 'self'"
}

var passkeysMarkerRe = regexp.MustCompile(`@\{([A-Za-z0-9_.-]+)\}`)

// renderPasskeysPage fills the page template with the messages of the language.
// Messages are HTML-escaped; the English result is byte-identical to the
// page before localization (apart from the JSON data block with the script strings).
func renderPasskeysPage(text *PageText) string {
	return passkeysMarkerRe.ReplaceAllStringFunc(WithFavicon(passkeysPageHTML), func(m string) string {
		key := m[2 : len(m)-1]

		switch key {
		case "asset.a11y-mode.css":
			return a11yModeCSSURL()
		case "asset.a11y-mode.js":
			return a11yModeJSURL()
		case "asset.passkeys-page.css":
			return hostedAssetURL(passkeysMount, "passkeys-page.css")
		case "asset.passkeys-page.js":
			return hostedAssetURL(passkeysMount, "passkeys-page.js")
		case "brand":
			return template.HTMLEscapeString(text.Brand)
		case "lang":
			return text.LangAttr()
		case "datablock":
			return string(text.DataBlock())
		case "passkeys.signedInAsHtml":
			return string(text.HTML(key, text.Args("who", template.HTML(`<strong id="me"></strong>`))))
		}

		return template.HTMLEscapeString(text.T(key))
	})
}

// passkeysPageHTML is the page template: a marker is replaced by the catalog message in the
// language of the request (see renderPasskeysPage).
const passkeysPageHTML = `<!DOCTYPE html>
<html@{lang}>
<head>
<meta charset="utf-8">
<title>@{passkeys.title} | @{brand}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<!--claviger-favicon-->
<link rel="stylesheet" href="@{asset.passkeys-page.css}">
<link rel="stylesheet" href="@{asset.a11y-mode.css}">
<script src="@{asset.a11y-mode.js}"></script>
@{datablock}</head>
<body>
<a class="skip" href="#app">@{a11y.skip}</a>
<header class="a11y-bar"><button type="button" id="a11yToggle" class="a11y-toggle" aria-pressed="false" hidden>@{a11y.toggle}</button></header>

<main class="card" id="app" tabindex="-1">
<h1>@{passkeys.title}</h1>
<p class="muted">@{passkeys.intro}</p>

<div id="msg"></div>

<section id="anon" aria-labelledby="anonHeading">
  <h2 id="anonHeading">@{js.passkeySignIn}</h2>
  <label for="identity">@{js.identityLabel}</label>
  <input type="text" id="identity" autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="username webauthn">
  <div id="captchaBox" hidden></div>
  <button type="button" id="btnLogin">@{passkeys.signInButton}</button>
  <div id="loginMsg"></div>
  <p class="muted hint" id="pwHint">
    @{passkeys.noPasskey} <button type="button" class="linklike" id="linkPasswordLogin" aria-controls="pwForm" aria-expanded="false">@{passkeys.noPasskeyLink}</button>
  </p>

  <div id="recovery" hidden>
    <p class="muted hint">
      @{passkeys.lostPrompt}
      <button type="button" class="linklike" id="linkRecovery" aria-controls="recoveryForm" aria-expanded="false">@{passkeys.lostLink}</button>
    </p>
    <div id="recoveryForm" hidden>
      <label for="recoveryEmail">@{orgs.email}</label>
      <input type="email" id="recoveryEmail" autocomplete="email">
      <button type="button" id="btnRecovery">@{passkeys.sendLink}</button>
      <div id="recoveryMsg"></div>
    </div>
  </div>

  <div id="pwForm" hidden>
    <hr>
    <h2>@{passkeys.passwordHeading}</h2>
    <label for="pwEmail">@{orgs.email}</label>
    <input type="email" id="pwEmail" autocomplete="username">
    <label for="pwPass">@{js.passwordLabel}</label>
    <input type="password" id="pwPass" autocomplete="current-password">
    <button type="button" id="btnPwLogin">@{js.signIn}</button>
    <div id="pwMsg"></div>
  </div>
</section>

<section id="authed" aria-labelledby="authedHeading" hidden>
  <h2 id="authedHeading">@{passkeys.yourPasskeys}</h2>
  <p>@{passkeys.signedInAsHtml} <button type="button" class="linklike" id="linkLogout">@{orgs.signOut}</button></p>
  <button type="button" id="btnRegister">@{passkeys.register}</button>
  <ul class="creds" id="creds"></ul>
</section>
</main>

<script type="module" src="@{asset.passkeys-page.js}"></script>
</body>
</html>
`
