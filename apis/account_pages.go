package apis

import (
	"html/template"
	"net/http"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/security"
)

// Fork-local: the public pages behind the links of the auth emails of app users
// (mails/hosted_links.go):
//
//	GET /auth/confirm-password-reset/{token}  choose a new password
//	GET /auth/confirm-verification/{token}    verify the email address
//	GET /auth/confirm-email-change/{token}    confirm a new email address
//	GET /auth/confirm-passkey-reset/{token}   register a new passkey (WebAuthn)
//
// Upstream opens these in the admin UI (/_/#/auth/confirm-...), which an edge
// gateway that guards /_ hides behind its own login. These pages have no
// dependency on the admin UI: they post the token to the ordinary confirm
// endpoints of the token's collection. Like the other hosted pages they carry
// no inline script or style, so the policy can forbid both.

const accountPagesCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

type accountPageKind struct {
	tokenType string
	title     string // catalog key of the heading
}

var accountPageKinds = map[string]accountPageKind{
	"confirm-password-reset": {core.TokenTypePasswordReset, "js.account.reset.title"},
	"confirm-verification":   {core.TokenTypeVerification, "js.account.verify.title"},
	"confirm-email-change":   {core.TokenTypeEmailChange, "js.account.emailChange.title"},
	"confirm-passkey-reset":  {core.TokenTypePasskeyReset, "js.account.passkey.title"},
}

func bindAccountPages(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Priority: 9998,
		Func: func(se *core.ServeEvent) error {
			for kind := range accountPageKinds {
				se.Router.GET("/auth/"+kind+"/{token}", accountPage(kind))
			}

			se.Router.GET("/api/account-pages.js", accountAsset("application/javascript; charset=utf-8", accountPagesJSVersioned))
			se.Router.GET("/api/account-pages.css", accountAsset("text/css; charset=utf-8", accountPagesCSS))

			return se.Next()
		},
	})
}

func accountAsset(contentType, body string) func(e *core.RequestEvent) error {
	hash := AssetHash(body)

	return func(e *core.RequestEvent) error {
		h := e.Response.Header()
		h.Set("Content-Type", contentType)
		h.Set("Cache-Control", AssetCacheControl(e.Request.URL.Query().Get("v"), hash))
		h.Set("X-Content-Type-Options", "nosniff")
		_, err := e.Response.Write([]byte(body))

		return err
	}
}

// accountTokenCollection returns the auth collection a token of the kind was
// issued for, or nil. The claims are read without verifying the signature: they
// only choose which endpoint the page posts to, and that endpoint verifies the
// token. A token of another kind, or of an unknown collection, gets nothing.
func accountTokenCollection(app core.App, token, tokenType string) *core.Collection {
	claims, err := security.ParseUnverifiedJWT(token)
	if err != nil {
		return nil
	}

	if t, _ := claims[core.TokenClaimType].(string); t != tokenType {
		return nil
	}

	id, _ := claims[core.TokenClaimCollectionId].(string)
	if id == "" {
		return nil
	}

	col, err := app.FindCachedCollectionByNameOrId(id)
	if err != nil || !col.IsAuth() {
		return nil
	}

	return col
}

// accountPageSubject finds the collection a page's token belongs to. The
// passkey reset and verification pages also show the account's email, so their
// token is fully verified (signature, expiry, token key) and the email is the
// record's own; a forged or expired link gets the invalid-link page. The other
// kinds read the unverified claims, which only choose the endpoint the page posts to.
func accountPageSubject(app core.App, kind, token, tokenType string) (*core.Collection, string) {
	if kind != "confirm-passkey-reset" && kind != "confirm-verification" {
		return accountTokenCollection(app, token, tokenType), ""
	}

	record, err := app.FindAuthRecordByToken(token, tokenType)
	if err != nil || record == nil {
		return nil, ""
	}

	return record.Collection(), record.Email()
}

func accountPage(kind string) func(e *core.RequestEvent) error {
	k := accountPageKinds[kind]

	return func(e *core.RequestEvent) error {
		text := NewPageText(e, "")
		token := e.Request.PathValue("token")

		d := accountPageData{Text: text, Kind: kind, Title: text.T(k.title)}

		status := http.StatusOK
		if col, email := accountPageSubject(e.App, kind, token, k.tokenType); col != nil {
			d.Collection = col.Name
			d.Token = token
			d.Email = email
			d.OtherWays = accountOtherWays(col)
		} else {
			status = http.StatusBadRequest
			d.Invalid = true
		}

		h := e.Response.Header()
		h.Set("Content-Security-Policy", accountPagesCSP)
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer") // the token is in the URL
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex")
		h.Set("Content-Type", "text/html; charset=utf-8")
		e.Response.WriteHeader(status)

		return accountPageTemplate.Execute(e.Response, d)
	}
}

// accountOtherWays reports whether a password or an email code can finish a
// sign-in on its own. With MFA enabled a single factor cannot, so both must be on.
func accountOtherWays(col *core.Collection) bool {
	if col.MFA.Enabled {
		return col.PasswordAuth.Enabled && col.OTP.Enabled
	}

	return col.PasswordAuth.Enabled || col.OTP.Enabled
}

type accountPageData struct {
	Text              *PageText
	Kind, Title       string
	Collection, Token string
	Email             string
	Invalid           bool
	// OtherWays: the collection offers sign-in by password or by an email code (both, with MFA),
	// so the page may say that those keep working while the passkey is made elsewhere
	OtherWays bool
}

var accountPageTemplate = template.Must(template.New("account").Funcs(template.FuncMap{
	"accountCSSHash": func() string { return AssetHash(accountPagesCSS) },
	"accountJSHash":  func() string { return AssetHash(accountPagesJSVersioned) },
}).Parse(WithFavicon(`<!doctype html>
<html lang="{{.Text.Lang}}"{{.Text.Attrs}}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>{{.Title}} | {{.Text.Brand}}</title>
<!--claviger-favicon-->
<link rel="stylesheet" href="/api/account-pages.css?v={{accountCSSHash}}">
{{.Text.DataBlock}}</head>
<body>
<main class="card" id="app" data-kind="{{.Kind}}" data-collection="{{.Collection}}" data-token="{{.Token}}">
<h1>{{.Title}}</h1>
{{if .Invalid}}<p class="msg err" role="alert">{{.Text.T "js.account.invalidLink"}}</p>
{{else if eq .Kind "confirm-password-reset"}}<form id="form" method="post">
<label>{{.Text.T "js.account.newPassword"}}<input name="password" type="password" autocomplete="new-password" required aria-describedby="status"></label>
<label>{{.Text.T "js.account.confirmPassword"}}<input name="passwordConfirm" type="password" autocomplete="new-password" required aria-describedby="status"></label>
<button type="submit">{{.Text.T "js.account.reset.button"}}</button>
</form>
{{else if eq .Kind "confirm-verification"}}<form id="form" method="post">
<p class="sub">{{.Text.T "js.account.verify.lead"}} <strong>{{.Email}}</strong></p>
<button type="submit">{{.Text.T "js.account.verify.button"}}</button>
<p class="sub">{{.Text.T "js.account.notMine.lead"}}</p>
<button type="button" id="notMine" class="plain">{{.Text.T "js.account.notMine.button"}}</button>
</form>
<p id="next" class="sub" hidden><a href="/">{{.Text.T "js.account.notMine.next"}}</a></p>
{{else if eq .Kind "confirm-passkey-reset"}}<form id="form" method="post">
<p class="sub">{{.Text.T "js.account.passkey.lead"}} <strong>{{.Email}}</strong></p>
<p class="sub">{{.Text.T "js.account.passkey.warning"}}</p>
<label>{{.Text.T "js.account.passkey.name"}}<input name="credentialName" type="text" autocomplete="off" maxlength="100"></label>
<div id="totpField" hidden><label>{{.Text.T "js.account.passkey.code"}}<input name="totpCode" type="text" inputmode="numeric" autocomplete="one-time-code" aria-describedby="status"></label></div>
<button type="submit">{{.Text.T "js.account.passkey.button"}}</button>
</form>
<div id="otherBrowser" hidden>
<p class="sub">{{.Text.T "js.passkeys.otherBrowser"}}{{if .OtherWays}} {{.Text.T "js.passkeys.signInKeepsWorking"}}{{end}}</p>
<button type="button" id="copyLink">{{.Text.T "js.passkeys.copyLink"}}</button>
<p id="copied" class="sub" role="status"></p>
</div>
<p id="done" class="sub" hidden><a href="/passkeys?collection={{.Collection}}">{{.Text.T "js.account.passkey.signIn"}}</a></p>
{{else}}<form id="form" method="post">
<p class="sub">{{.Text.T "js.account.emailChange.lead"}}</p>
<label>{{.Text.T "js.passwordLabel"}}<input name="password" type="password" autocomplete="current-password" required aria-describedby="status"></label>
<button type="submit">{{.Text.T "js.account.emailChange.button"}}</button>
</form>
{{end}}<p id="status" class="msg" role="status" hidden></p>
</main>
{{if not .Invalid}}<script type="module" src="/api/account-pages.js?v={{accountJSHash}}"></script>{{end}}
</body>
</html>`)))

// accountPagesJSVersioned is the script as served: its import of the passkeys
// client names the client's versioned URL, so a cached older client (which may
// lack an export the page needs) is never paired with this script.
var accountPagesJSVersioned = rewritePasskeysClientImport(accountPagesJS)

const accountPagesJS = `// posts the token of the email link to the confirm endpoint of its collection
// the passkeys client is loaded only by the passkey-reset path (see passkeyReset),
// so the other kinds never depend on a client that a mixed-version rollout may lack

let MESSAGES = {};
try { MESSAGES = JSON.parse(document.getElementById("i18n").textContent); } catch (e) { /* English keys show */ }
const t = (key, args) => {
  const msg = Object.prototype.hasOwnProperty.call(MESSAGES, key) ? MESSAGES[key] : key;
  return msg.replace(/\{(\w+)\}/g, (m, k) => (args && k in args ? args[k] : m));
};

const root = document.getElementById("app");
const form = root.querySelector("#form");
const statusEl = root.querySelector("#status");
const { kind, collection, token } = root.dataset;

function show(text, ok) {
  statusEl.textContent = text;
  statusEl.className = "msg " + (ok ? "ok" : "err");
  statusEl.setAttribute("role", ok ? "status" : "alert");
  statusEl.hidden = !text;
}

// the first field message of an API error, if it has one
function fieldMessage(body) {
  const data = body && body.data;
  if (!data) return "";
  for (const k of Object.keys(data)) {
    if (k !== "token" && data[k] && data[k].message) return data[k].message;
  }
  return "";
}

// base64url <-> ArrayBuffer, as in the sign-in page
const b64uToBuf = (s) => {
  s = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
};
const bufToB64u = (buf) => {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
function decodeOptions(o) {
  if (o && o.publicKey) o = o.publicKey;
  if (o.challenge) o.challenge = b64uToBuf(o.challenge);
  if (o.user && o.user.id) o.user.id = b64uToBuf(o.user.id);
  for (const k of ["allowCredentials", "excludeCredentials"]) {
    if (Array.isArray(o[k])) o[k] = o[k].map((c) => ({ ...c, id: b64uToBuf(c.id) }));
  }
  return o;
}

// The response of a successful begin (options and session token), kept so that
// a cancelled or failed browser prompt can be retried without a second begin:
// begin spends the authenticator or backup code of an account that has one.
let begun = null;

async function beginReset(base, field) {
  const code = field.value.trim();
  const res = await fetch(base + "begin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(code ? { token, totpCode: code } : { token }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const c = body && body.data && body.data.totpCode;
    if (c) {
      // the account has an authenticator app: ask for a code
      document.getElementById("totpField").hidden = false;
      field.focus();
      show(t(c.code === "validation_invalid_totp" ? "js.account.passkey.wrongCode" : "js.account.passkey.needCode"), false);
    } else if (res.status === 429) show(t("js.tooMany"), false);
    else if (body && body.data && body.data.token) show(t("js.account.invalidLink"), false);
    else show(t("js.account.failed"), false);
    return null;
  }
  // the code is spent: do not keep it in the page
  field.value = "";
  return body;
}

// tells the person this browser cannot make the passkey and offers the link for another one
function showOtherBrowser(domain) {
  show(t("js.passkeys.unsupportedDomain", { domain }) + " " + t("js.passkeys.unsupportedDomainHint"), false);
  const box = document.getElementById("otherBrowser");
  if (!box) return;
  box.hidden = false;
  const copy = document.getElementById("copyLink");
  if (!navigator.clipboard || !navigator.clipboard.writeText) {
    copy.hidden = true;
    return;
  }
  if (!copy.dataset.bound) {
    copy.dataset.bound = "1";
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(location.href);
        document.getElementById("copied").textContent = t("js.passkeys.linkCopied");
      } catch (e) {
        document.getElementById("copied").textContent = "";
      }
    });
  }
}

// registers a new passkey with the emailed token (begin, the browser, finish)
async function passkeyReset() {
  if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
    return show(t("js.account.passkey.unsupported"), false);
  }
  const base = "/api/collections/" + encodeURIComponent(collection) + "/confirm-passkey-reset/";
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    if (!begun) {
      begun = await beginReset(base, form.elements.totpCode);
      if (!begun) return;
    }
    let cred;
    // a fresh copy each time: decodeOptions changes what it is given
    const publicKey = decodeOptions(structuredClone(begun.options || begun.publicKey || begun));
    try {
      cred = await navigator.credentials.create({ publicKey });
    } catch (e) {
      const { classifyCeremonyError } = await import("/api/passkeys-client.js");
      const c = classifyCeremonyError(e, publicKey);
      if (c.kind === "unsupported-domain") {
        // this browser cannot use the passkey domain: the same link opens in another one
        // (the begin is kept: it is not spent by a refusal that happens before any prompt)
        showOtherBrowser(c.domain);
        return;
      }
      return show(t("js.account.passkey.cancelled"), false);
    }
    const fres = await fetch(base + "finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token,
        sessionToken: begun.sessionToken,
        name: form.elements.credentialName.value.trim(),
        id: cred.id,
        rawId: bufToB64u(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: {
          attestationObject: bufToB64u(cred.response.attestationObject),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        },
      }),
    });
    if (!fres.ok) {
      // the session is single use: a refused finish needs a new begin (and a new code)
      begun = null;
      return show(fres.status === 429 ? t("js.tooMany") : t("js.account.failed"), false);
    }
    form.hidden = true;
    document.getElementById("done").hidden = false;
    show(t("js.account.passkey.done"), true);
  } catch (e) {
    begun = null;
    show(t("js.account.failed"), false);
  } finally {
    button.disabled = false;
  }
}

// "I did not create this account": everything that was set on it goes, then the
// owner of the address sets a sign-in of their own
async function notMine() {
  show("");
  const buttons = form.querySelectorAll("button");
  buttons.forEach((b) => { b.disabled = true; });
  try {
    const res = await fetch("/api/collections/" + encodeURIComponent(collection) + "/reject-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const body = await res.json().catch(() => ({}));
    if (res.ok) {
      form.hidden = true;
      if (body.next) {
        const next = document.getElementById("next");
        next.querySelector("a").href = body.next;
        next.hidden = false;
      }
      return show(t("js.account.notMine.done"), true);
    }
    if (res.status === 429) return show(t("js.tooMany"), false);
    const c = body && body.data && body.data.token;
    if (c) return show(t(c.code === "verification_already_confirmed" ? "js.account.notMine.late" : "js.account.invalidLink"), false);
    show(fieldMessage(body) || t("js.account.failed"), false);
  } catch (e) {
    show(t("js.account.failed"), false);
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

const notMineButton = document.getElementById("notMine");
if (notMineButton) notMineButton.addEventListener("click", notMine);

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  show("");
  if (kind === "confirm-passkey-reset") return passkeyReset();
  const payload = { token };
  if (kind === "confirm-password-reset") {
    payload.password = form.elements.password.value;
    payload.passwordConfirm = form.elements.passwordConfirm.value;
    if (payload.password !== payload.passwordConfirm) return show(t("js.account.mismatch"), false);
  } else if (kind === "confirm-email-change") {
    payload.password = form.elements.password.value;
  }
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    const res = await fetch("/api/collections/" + encodeURIComponent(collection) + "/" + kind, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      form.hidden = true;
      return show(t(kind === "confirm-password-reset" ? "js.account.reset.done"
        : kind === "confirm-verification" ? "js.account.verify.done" : "js.account.emailChange.done"), true);
    }
    const body = await res.json().catch(() => ({}));
    if (res.status === 429) return show(t("js.tooMany"), false);
    if (body && body.data && body.data.token) return show(t("js.account.invalidLink"), false);
    if (kind === "confirm-email-change" && body && body.data && body.data.password) return show(t("js.account.wrongPassword"), false);
    show(fieldMessage(body) || t("js.account.failed"), false);
  } catch (e) {
    show(t("js.account.failed"), false);
  } finally {
    button.disabled = false;
  }
});
`

const accountPagesCSS = `* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px;
  background: var(--bg); color: var(--fg); font: 15px/1.5 var(--body); }
.card { width: 100%; max-width: 400px; background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 28px 24px; }
h1 { margin: 0 0 4px; font-size: 1.4rem; }
.sub { color: var(--muted); margin: 8px 0 0; }
label { display: block; margin-top: 14px; font-weight: 500; }
input { display: block; width: 100%; margin-top: 4px; padding: 10px; font: inherit; color: inherit;
  background: transparent; border: 1px solid var(--line); border-radius: 8px; }
input:focus-visible, button:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
button { width: 100%; margin-top: 16px; padding: 10px 14px; font: inherit; font-weight: 600; cursor: pointer;
  color: var(--btn-ink); background: var(--btn-bg); border: 1px solid var(--btn-bg); border-radius: 8px; }
button.plain { color: inherit; background: transparent; border-color: var(--line); }
button[disabled] { opacity: .55; cursor: not-allowed; }
.msg { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; }
.msg.err { background: var(--err-bg); color: var(--err-fg); } .msg.ok { background: var(--ok-bg); color: var(--ok-fg); }
[hidden] { display: none !important; }
`
