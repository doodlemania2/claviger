package apis

import (
	"html/template"
	"net/http"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
)

// Fork-local (Claviger #86, 86-6 stage 2): the hosted vault page.
//
//	GET /pastoral-vault/{slug}     enroll, unlock, write and read the signed-in person's own vault notes in org {slug}
//
// The page is a shell: it looks nothing up, so it reveals nothing to a
// stranger, and it carries the same strict Content-Security-Policy as the
// other hosted pages (no inline script; the script is /orgs/assets/vault.js
// and its crypto module /orgs/assets/vaultcrypto.js, both content-hash
// versioned). All encryption happens in that script with Web Crypto: the
// server only ever sees ciphertext. Strings come from the message catalog.

var vaultPageTemplates = template.Must(template.Must(orgsPageTemplates.Clone()).Parse(versionOrgsAssetRefs(`
{{define "vault"}}{{template "head" .}}
<link rel="stylesheet" href="/orgs/assets/vault.css">
<main class="card wide" id="app" data-page="vault" data-collection="{{.Collection}}" data-slug="{{.Slug}}">
<p id="vstatus" class="msg err" role="alert" tabindex="-1" hidden></p>
<div id="captchaBox" hidden></div>

{{template "signin" .}}

<div id="main" hidden>
<header class="bar noprint">
<div><h1>{{.Text.T "orgs.vault.title"}}</h1><p class="muted">{{.Text.T "orgs.vault.intro"}}</p></div>
<button id="signout" type="button" class="secondary">{{.Text.T "orgs.signOut"}}</button>
</header>
<p class="muted noprint" id="limit">{{.Text.T "orgs.vault.limit"}}</p>
<p class="msg err noprint" id="noBreakGlass">{{.Text.T "orgs.vault.noBreakGlass"}}</p>
<p id="loading" class="muted noprint" role="status">{{.Text.T "orgs.vault.loading"}}</p>
<p id="prfInfo" class="muted noprint" hidden></p>

<section id="notEnabled" class="noprint" hidden><p>{{.Text.T "orgs.vault.notEnabled"}}</p></section>

<section id="enroll" hidden aria-labelledby="enrollH">
<h2 id="enrollH" class="noprint">{{.Text.T "orgs.vault.enroll.title"}}</h2>
<p class="noprint">{{.Text.T "orgs.vault.enroll.intro"}}</p>
<p class="warn noprint" role="note">{{.Text.T "orgs.vault.enroll.warning"}}</p>
<div class="stack">
<button id="rkMake" type="button" class="noprint">{{.Text.T "orgs.vault.enroll.make"}}</button>
<div id="rkBox" class="rkbox" hidden>
<p class="rkprint"><strong>{{.Text.T "orgs.vault.enroll.printHeading"}}</strong></p>
<p class="muted">{{.Text.T "orgs.vault.enroll.keyHelp"}}</p>
<p id="rkCode" class="rkcode" lang="en" dir="ltr"></p>
<p class="rkprint">{{.Text.T "orgs.vault.enroll.warning"}}</p>
<button id="rkPrint" type="button" class="secondary noprint">{{.Text.T "orgs.vault.enroll.print"}}</button>
</div>
<form id="rkForm" class="noprint" hidden>
<label>{{.Text.T "orgs.vault.enroll.retypeLabel"}}<input id="rkRetype" class="codeinput" autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck="false" required></label>
<button type="submit">{{.Text.T "orgs.vault.enroll.check"}}</button>
</form>
<div id="prfBox" class="noprint" hidden>
<h3>{{.Text.T "orgs.vault.enroll.prfTitle"}}</h3>
<p class="muted">{{.Text.T "orgs.vault.enroll.prfHelp"}}</p>
<button id="prfAdd" type="button" class="secondary">{{.Text.T "orgs.vault.enroll.prfButton"}}</button>
<button id="prfNew" type="button" class="secondary">{{.Text.T "orgs.vault.enroll.prfNew"}}</button>
</div>
<button id="finish" type="button" class="noprint" hidden>{{.Text.T "orgs.vault.enroll.finish"}}</button>
<button id="rkCancel" type="button" class="secondary noprint" hidden>{{.Text.T "orgs.vault.cancel"}}</button>
</div>
</section>

<section id="unlock" class="noprint" hidden aria-labelledby="unlockH">
<h2 id="unlockH">{{.Text.T "orgs.vault.unlock.title"}}</h2>
<button id="unlockPrf" type="button" hidden>{{.Text.T "orgs.vault.unlock.passkey"}}</button>
<form id="unlockForm">
<label>{{.Text.T "orgs.vault.unlock.recoveryLabel"}}<input id="unlockKey" class="codeinput" autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck="false" required></label>
<button type="submit" class="secondary">{{.Text.T "orgs.vault.unlock.recovery"}}</button>
</form>
</section>

<section id="notes" class="noprint" hidden aria-labelledby="notesH">
<header class="bar"><h2 id="notesH">{{.Text.T "orgs.vault.notes.title"}}</h2>
<span><button id="newKey" type="button" class="secondary">{{.Text.T "orgs.vault.notes.newKey"}}</button>
<button id="prfAdd2" type="button" class="secondary" hidden>{{.Text.T "orgs.vault.notes.addPasskey"}}</button>
<button id="prfNew2" type="button" class="secondary" hidden>{{.Text.T "orgs.vault.enroll.prfNew"}}</button>
<button id="lock" type="button" class="secondary">{{.Text.T "orgs.vault.lock"}}</button></span></header>
<p class="muted" id="newKeyNote">{{.Text.T "orgs.vault.notes.newKeyNote"}}</p>
<form id="noteForm">
<label>{{.Text.T "orgs.vault.notes.new"}}<textarea id="noteText" rows="6" required></textarea></label>
<button type="submit">{{.Text.T "orgs.vault.notes.save"}}</button>
</form>
<ul id="noteList" class="notelist" aria-live="polite"></ul>
</section>
</div>
</main>
<script type="module" src="/orgs/assets/vault.js"></script>
</body></html>{{end}}
`)))

func bindPastoralVaultPages(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Id:       "__clvPastoralVaultPage__",
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			se.Router.GET("/pastoral-vault/{slug}", pastoralVaultPage)

			return se.Next()
		},
	})
}

func pastoralVaultPage(e *core.RequestEvent) error {
	slug := e.Request.PathValue("slug")
	if !orgSlugPageRegex.MatchString(slug) {
		return orgsErrorPage(e, http.StatusNotFound, "orgs.err.notFound")
	}

	col, err := core.OrgUserCollection(e.App)
	if err != nil {
		return orgsErrorPage(e, http.StatusNotFound, "orgs.err.orgsUnavailable")
	}

	orgsPageHeaders(e)

	text := NewPageText(e, "")
	e.Response.WriteHeader(http.StatusOK)

	return vaultPageTemplates.ExecuteTemplate(e.Response, "vault", orgsPageData{
		Text: text, Title: text.T("orgs.vault.title"), Collection: col.Name, Slug: slug,
	})
}
