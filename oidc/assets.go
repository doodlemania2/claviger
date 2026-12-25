package oidc

// The CSS and scripts of the hosted pages are served as files, never inlined,
// so the Content-Security-Policy can forbid inline script and style.

const oidcCSS = `* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px;
  background: var(--bg); color: var(--fg); font: 15px/1.5 var(--body); }
.card { width: 100%; max-width: 400px; background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 28px 24px; }
h1 { margin: 0 0 4px; font-size: 1.4rem; }
.sub, .muted { color: var(--muted); }
.sub { margin: 0 0 16px; }
label { display: block; margin-top: 14px; font-weight: 500; }
input { display: block; width: 100%; margin-top: 4px; padding: 10px; font: inherit; color: inherit;
  background: transparent; border: 1px solid var(--line); border-radius: 8px; }
input:focus-visible, button:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
button { width: 100%; margin-top: 16px; padding: 10px 14px; font: inherit; font-weight: 600; cursor: pointer;
  color: var(--btn-ink); background: var(--btn-bg); border: 1px solid var(--btn-bg); border-radius: 8px; }
button.secondary { color: var(--fg); background: transparent; border-color: var(--line); }
button.link { width: auto; margin-top: 10px; padding: 0; font-weight: 500; color: var(--link); background: none; border: 0; text-decoration: underline; }
button[disabled] { opacity: .55; cursor: not-allowed; }
.row { display: flex; gap: 8px; } .row button { margin-top: 20px; }
.or { display: flex; align-items: center; gap: 10px; margin-top: 18px; color: var(--muted); font-size: .85rem; }
.or::before, .or::after { content: ""; flex: 1; border-top: 1px solid var(--line); }
.msg { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; }
.msg.err { background: var(--err-bg); color: var(--err-fg); } .msg.ok { background: var(--ok-bg); color: var(--ok-fg); }
.scopes { list-style: none; margin: 14px 0 0; padding: 0; }
.scopes li { padding: 10px 0; border-top: 1px solid var(--line); } .scopes li span { display: block; color: var(--muted); font-size: .9rem; }
.brandbar { display: flex; align-items: center; gap: 10px; margin: 0 0 14px; }
.brandbar img { display: block; max-height: 28px; max-width: 160px; width: auto; height: 28px; }
.brandbar .x { color: var(--muted); }
.powered { margin: 18px 0 0; font-size: .8rem; text-align: center; }
[hidden] { display: none !important; }
`

const loginJS = `import { PasskeysClient, ceremonyKind, ceremonyDomain } from "/api/passkeys-client.js";

// the strings of the page, in the language the server negotiated (the JSON data block in the head)
let MESSAGES = {};
try { MESSAGES = JSON.parse(document.getElementById("i18n").textContent); } catch (e) { /* English keys show */ }
const t = (key) => (Object.prototype.hasOwnProperty.call(MESSAGES, key) ? MESSAGES[key] : key);

const root = document.getElementById("app");
const requestID = root.dataset.request;
const collection = root.dataset.collection;
const captchaBox = root.querySelector("#captchaBox");
const pw = root.querySelector("#pw");
const totp = root.querySelector("#totp");
const passkeyBox = root.querySelector("#passkeyBox");
const oauthBox = root.querySelector("#oauthBox");
const oauthList = root.querySelector("#oauthList");
const passkeyBtn = root.querySelector("#passkey");
const statusEl = root.querySelector("#status");
const smsBox = root.querySelector("#smsBox");
const smsPhone = root.querySelector("#smsPhone");
const smsCode = root.querySelector("#smsCode");

let mfaId = "";

if (root.dataset.loginHint) pw.elements.identity.value = root.dataset.loginHint;

// the message sits right under the forms and the fields point at it (aria-describedby in the page)
function fail(text) {
  statusEl.className = "msg err";
  statusEl.setAttribute("role", "alert");
  statusEl.textContent = text;
  statusEl.hidden = !text;
  for (const f of root.querySelectorAll("#pw input, #totp input, #smsPhone input, #smsCode input, #forgot input")) {
    if (text) f.setAttribute("aria-invalid", "true");
    else f.removeAttribute("aria-invalid");
  }
}

// a note in the status line (a confirmation, not an error)
function note(text) {
  fail(text);
  statusEl.className = "msg ok";
  statusEl.setAttribute("role", "status");
  for (const f of root.querySelectorAll("input[aria-invalid]")) f.removeAttribute("aria-invalid");
}

// ---- connect an Apple / Microsoft / ... sign-in that has no account yet ------
// A provider identity that matches no account (another address, or Apple's Hide
// My Email) cannot sign in on its own when the collection does not create
// accounts. The page remembers which provider it was (in memory only, never in
// the URL) and, after the person has signed in another way, offers to connect
// it: the provider's sign-in runs again with the account's token, and
// auth-with-oauth2 links that identity to the signed-in account.
let pendingLink = null;

// the record id in a Claviger token (the payload is not secret; the server verifies the token)
function tokenRecordId(token) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(part + "===".slice((part.length + 3) % 4))).id || "";
  } catch (e) {
    return "";
  }
}

async function finish(token) {
  if (pendingLink) return askLink(token);
  return finishWith(token);
}

function askLink(token) {
  const p = pendingLink;
  for (const el of [pw, totp, smsBox, oauthBox, passkeyBox, root.querySelector("#forgot"), root.querySelector("#ssoBox")]) el.hidden = true;
  fail("");
  root.querySelector("#linkAsk").textContent = fmt("js.oidc.linkAsk", { provider: p.label });
  const yes = root.querySelector("#linkYes");
  yes.textContent = fmt("js.oidc.linkConnect", { provider: p.label });
  yes.onclick = async () => {
    yes.disabled = true;
    try { await oauthSignIn(p.name, p.label, token); } finally { yes.disabled = false; }
  };
  root.querySelector("#linkNo").onclick = () => finishWith(token);
  root.querySelector("#linkBox").hidden = false;
}

async function finishWith(token) {
  const res = await fetch(root.dataset.finish || "/oidc/login/finish", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", Authorization: token },
    body: JSON.stringify({ authRequestID: requestID, ref: requestID }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.redirect) {
    fail(body.message || t("js.oidc.finishFailed"));
    return;
  }
  window.location.assign(body.redirect);
}

async function post(path, payload, extraHeaders) {
  const res = await fetch("/api/collections/" + encodeURIComponent(collection) + path, {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json", "X-Claviger-Sign-In": requestID }, extraHeaders || {}),
    body: JSON.stringify(payload),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

// ---- optional captcha (auth-methods "captcha") ----------------------------
// The provider script is loaded only when the collection requires a captcha
// for the action being performed, and never otherwise. The server extends the
// page policy with the provider's domains in exactly the same case.
let captchaCfg = null;
const captchaScripts = {};
const CAPTCHA_SRC = {
  turnstile: () => "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
  hcaptcha: () => "https://js.hcaptcha.com/1/api.js?render=explicit",
  recaptchaV2: () => "https://www.google.com/recaptcha/api.js?render=explicit",
  recaptchaV3: (cfg) => "https://www.google.com/recaptcha/api.js?render=" + encodeURIComponent(cfg.siteKey),
};

function loadCaptchaScript(cfg) {
  const src = CAPTCHA_SRC[cfg.provider] && CAPTCHA_SRC[cfg.provider](cfg);
  if (!src) return Promise.reject(new Error(t("js.captcha.unsupported")));
  if (!captchaScripts[src]) {
    captchaScripts[src] = new Promise((resolve, reject) => {
      const el = document.createElement("script");
      el.src = src;
      el.async = true;
      el.onload = resolve;
      el.onerror = () => reject(new Error(t("js.captcha.loadFailed")));
      document.head.appendChild(el);
    });
  }
  return captchaScripts[src];
}

async function getCaptchaToken(action) {
  const cfg = captchaCfg;
  if (!cfg || !cfg.required || cfg.required.indexOf(action) < 0) return undefined;
  await loadCaptchaScript(cfg);
  if (cfg.provider === "recaptchaV3") {
    await new Promise((r) => window.grecaptcha.ready(r));
    return window.grecaptcha.execute(cfg.siteKey, { action });
  }
  const api = cfg.provider === "turnstile" ? window.turnstile : cfg.provider === "hcaptcha" ? window.hcaptcha : window.grecaptcha;
  if (cfg.provider === "recaptchaV2") await new Promise((r) => window.grecaptcha.ready(r));
  captchaBox.hidden = false;
  captchaBox.textContent = "";
  const holder = document.createElement("div");
  captchaBox.appendChild(holder);
  return new Promise((resolve, reject) => {
    const done = (fn, v) => { captchaBox.hidden = true; captchaBox.textContent = ""; fn(v); };
    api.render(holder, {
      sitekey: cfg.siteKey,
      action: cfg.provider === "turnstile" ? action : undefined,
      callback: (token) => done(resolve, token),
      "error-callback": () => done(reject, new Error(t("js.captcha.failed"))),
      "expired-callback": () => done(reject, new Error(t("js.captcha.expired"))),
    });
  });
}

function isCaptchaFailure(r) {
  return r.status === 400 && r.body && r.body.data && r.body.data.captchaToken;
}

function secondFactor(body) {
  if (body && body.mfaId && body.totp) {
    mfaId = body.mfaId;
    pw.hidden = true;
    passkeyBox.hidden = true;
    smsBox.hidden = true;
    totp.hidden = false;
    totp.elements.code.focus();
    fail("");
    return true;
  }
  if (body && body.mfaId) {
    fail(t("js.signin.unsupportedFactor"));
    return true;
  }
  return false;
}

// ---- sign in with an OAuth2 provider (Microsoft, Apple, Google, ...) --------
// In the same window, like any OIDC redirect (#186): a native app that signs in
// through the system auth session (iOS ASWebAuthenticationSession, Android
// Custom Tabs) has one window, so a pop-up waiting on a realtime connection
// loses the answer there. The page registers the attempt with the server
// (bound to this browser by an HttpOnly cookie), goes to the provider, and
// comes back here with only the attempt's state in the fragment; it then
// collects the code once and exchanges it at auth-with-oauth2.
function fmt(key, vars) {
  return t(key).replace(/\{(\w+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(vars, k) ? vars[k] : m));
}

function renderOAuth(methods) {
  const o = methods && methods.oauth2;
  if (!o || !o.enabled || !Array.isArray(o.providers) || !o.providers.length) return false;
  for (const p of o.providers) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "secondary";
    b.dataset.provider = p.name;
    b.textContent = fmt("js.oidc.continueWith", { provider: p.displayName || p.name });
    b.addEventListener("click", () => oauthSignIn(p.name, p.displayName || p.name));
    oauthList.appendChild(b);
  }
  oauthBox.hidden = false;
  return true;
}

async function oauthSignIn(name, label, linkToken) {
  fail("");
  const buttons = oauthList.querySelectorAll("button");
  buttons.forEach((b) => { b.disabled = true; });
  try {
    // a fresh list: its state and code verifier belong to this attempt
    const methods = await new PasskeysClient({ baseUrl: window.location.origin, collection }).methods();
    const provider = ((methods.oauth2 && methods.oauth2.providers) || []).find((p) => p.name === name);
    if (!provider) throw new Error("provider");

    const res = await fetch("/api/oauth2-same-window/start", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        collection,
        provider: provider.name,
        codeVerifier: provider.codeVerifier || "",
        returnTo: window.location.pathname + window.location.search,
        linkToken: linkToken || "",
      }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !body.state) throw new Error(res.status === 429 ? "busy" : "start"); // authURL: only when the app asked for a new sign-in

    window.location.assign((body.authURL || provider.authURL.replace(/([?&])state=[^&]*/, "$1state=" + encodeURIComponent(body.state))) + encodeURIComponent(window.location.origin + "/api/oauth2-redirect"));
    // the page is leaving: the buttons stay disabled (see the pageshow handler below)
  } catch (err) {
    buttons.forEach((b) => { b.disabled = false; });
    if (err && err.message === "busy") return fail(t("js.tooMany"));
    fail(fmt(linkToken ? "js.oidc.linkFailed" : "js.oidc.oauthFailed", { provider: label }));
  }
}

// the label of a provider, as the button shows it
function providerLabel(methods, name) {
  const p = ((methods && methods.oauth2 && methods.oauth2.providers) || []).find((x) => x.name === name);
  return (p && (p.displayName || p.name)) || name;
}

// back from the provider: "#oauth2=<state>", or "#oauth2=expired" (the
// ticket that proves this browser came back is an HttpOnly cookie)
async function oauthReturn(methods) {
  const m = /^#oauth2=(?:(expired)|([A-Za-z0-9_]+))$/.exec(window.location.hash);
  if (!m) return false;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  if (m[1]) { fail(t("js.oidc.oauthReturnFailed")); return false; }

  const res = await fetch("/api/oauth2-same-window/finish", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ state: m[2] }),
  });
  const b = await res.json().catch(() => ({}));
  if (!res.ok || !b.code) {
    const code = b && b.data && b.data.oauth2 && b.data.oauth2.code;
    fail(t(code === "other_browser" ? "js.sso.err.other_browser" : "js.oidc.oauthReturnFailed"));
    return false;
  }
  if (b.collection !== collection) { fail(t("js.oidc.oauthReturnFailed")); return false; }

  const label = providerLabel(methods, b.provider);
  return await oauthComplete(b.provider, label, b.linkToken || "", b.code, b.codeVerifier || "");
}

// a page restored from the back-forward cache (back from the provider without
// an answer): the buttons were left disabled when it went to the provider
window.addEventListener("pageshow", (ev) => {
  if (ev.persisted) oauthList.querySelectorAll("button").forEach((b) => { b.disabled = false; });
});

// exchange the provider's code for the Claviger sign-in (or link it to the
// account of linkToken)
async function oauthComplete(name, label, linkToken, code, codeVerifier) {
  const r = await post("/auth-with-oauth2", {
    provider: name,
    code,
    codeVerifier,
    redirectURL: window.location.origin + "/api/oauth2-redirect",
  }, linkToken ? { Authorization: linkToken } : undefined);
  if (linkToken) {
    // linked to the account that just signed in: 200 with that account, or
    // 401 with an mfaId when the account needs a second factor (the link is
    // saved before that check); the sign-in itself continues with linkToken
    const linked = (r.status === 200 && r.body.record && r.body.record.id === tokenRecordId(linkToken)) ||
      (r.status === 401 && r.body && r.body.mfaId);
    if (linked) { pendingLink = null; await finishWith(linkToken); return true; }
    // still signed in: offer the choice again (try to connect, or go on without it)
    pendingLink = { name, label };
    askLink(linkToken);
    fail(fmt("js.oidc.linkFailed", { provider: label }));
    return true;
  }
  if (r.status === 200 && r.body.token) { await finish(r.body.token); return true; }
  if (askKeep(r.body) || (r.status === 401 && secondFactor(r.body))) return true;
  const refusal = (r.body && r.body.data && r.body.data.oauth2 && r.body.data.oauth2.code) || "";
  if (refusal === "oauth2_no_account") {
    // no account uses this identity and the collection does not create one
    pendingLink = { name, label };
    fail(fmt("js.oidc.noAccountLink", { provider: label }));
    if (!pw.hidden) pw.elements.identity.focus();
    return false;
  }
  fail(r.status === 429 ? t("js.tooMany") : refusal === "oauth2_not_fresh" ? t("js.oidc.notFresh") : fmt("js.oidc.oauthFailed", { provider: label }));
  return false;
}

pw.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  fail("");
  const headers = {};
  try {
    const captcha = await getCaptchaToken("login");
    if (captcha) headers["X-Captcha-Token"] = captcha;
  } catch (err) {
    fail(err.message || t("js.captcha.incomplete"));
    return;
  }
  const r = await post("/auth-with-password", {
    identity: pw.elements.identity.value.trim(),
    password: pw.elements.password.value,
  }, headers);
  if (r.status === 200 && r.body.token) return finish(r.body.token);
  if (askKeep(r.body) || (r.status === 401 && secondFactor(r.body))) return;
  if (isCaptchaFailure(r)) return fail(t("js.captcha.checkFailed"));
  fail(r.status === 429 ? t("js.tooMany") : t("js.signin.wrongCredentials"));
});

totp.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  fail("");
  const r = await post("/auth-with-totp", { mfaId, code: totp.elements.code.value.trim() });
  if (r.status === 200 && r.body.token) return finish(r.body.token);
  fail(r.status === 429 ? t("js.tooMany") : t("js.signin.codeRejected"));
});

// ---- sign in with a code sent by text message (#178) -------------------------
let smsOtpId = "";
let smsAbort = null;

// Web OTP: a phone that received "@host #code" can offer the code to this page
function smsAutofill() {
  if (!("OTPCredential" in window)) return;
  if (smsAbort) smsAbort.abort();
  smsAbort = new AbortController();
  navigator.credentials.get({ otp: { transport: ["sms"] }, signal: smsAbort.signal })
    .then((cred) => {
      if (cred && cred.code && !smsCode.hidden) {
        smsCode.elements.code.value = cred.code;
        smsCode.requestSubmit();
      }
    })
    .catch(() => { /* typed by hand instead */ });
}

async function smsRequest() {
  fail("");
  const headers = {};
  try {
    const captcha = await getCaptchaToken("otp_request");
    if (captcha) headers["X-Captcha-Token"] = captcha;
  } catch (err) {
    fail(err.message || t("js.captcha.incomplete"));
    return;
  }
  const phone = smsPhone.elements.phone.value.trim();
  const r = await post("/request-sms-otp", { phone }, headers);
  if (r.status === 200 && r.body.otpId) {
    smsOtpId = r.body.otpId;
    smsPhone.hidden = true;
    smsCode.hidden = false;
    root.querySelector("#smsSent").textContent = fmt("js.sms.sent", { phone });
    smsCode.elements.code.value = "";
    smsCode.elements.code.focus();
    smsAutofill();
    return;
  }
  if (isCaptchaFailure(r)) return fail(t("js.captcha.checkFailed"));
  if (r.status === 429) return fail(t("js.sms.tooMany"));
  const phoneErr = r.status === 400 && r.body && r.body.data && r.body.data.phone;
  if (phoneErr) return fail(t(phoneErr.code === "validation_sms_otp_region" ? "js.sms.regionRefused" : "js.sms.badNumber"));
  fail(t("js.sms.sendFailed"));
}

smsPhone.addEventListener("submit", (ev) => {
  ev.preventDefault();
  smsRequest();
});

root.querySelector("#smsResend").addEventListener("click", () => smsRequest());

root.querySelector("#smsChange").addEventListener("click", () => {
  if (smsAbort) smsAbort.abort();
  fail("");
  smsOtpId = "";
  smsCode.hidden = true;
  smsPhone.hidden = false;
  smsPhone.elements.phone.focus();
});

smsCode.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  fail("");
  const r = await post("/auth-with-sms-otp", { otpId: smsOtpId, code: smsCode.elements.code.value.trim() });
  if (r.status === 200 && r.body.token) {
    if (smsAbort) smsAbort.abort();
    return finish(r.body.token);
  }
  if (r.status === 401 && secondFactor(r.body)) return;
  fail(r.status === 429 ? t("js.tooMany") : t("js.signin.codeRejected"));
});

passkeyBtn.addEventListener("click", async () => {
  fail("");
  const client = new PasskeysClient({ baseUrl: window.location.origin, collection, getCaptchaToken, signInRef: requestID });
  try {
    const identity = pw.elements.identity.value.trim();
    if (!identity) {
      fail(t("js.oidc.enterIdentity"));
      return;
    }
    const res = await client.login(identity);
    if (res && res.token) return finish(res.token);
    if (!secondFactor(res)) fail(t("js.signin.passkeyIncomplete"));
  } catch (err) {
    if (err && err.status === 401 && secondFactor(err.response)) return;
    if (err && err.status === 400 && err.response && err.response.data && err.response.data.captchaToken) return fail(t("js.captcha.checkFailed"));
    if (err && err.status === 429) return fail(t("js.tooMany"));
    if (ceremonyKind(err) === "unsupported-domain") { // fall through to the other methods, the first one focused
      fail(fmt("js.passkeys.unsupportedDomain", { domain: ceremonyDomain(err) }) + " " + fmt("js.passkeys.unsupportedDomainHint"));
      return (!pw.hidden ? pw.elements.password : smsPhone.elements.phone).focus();
    }
    fail(err && /captcha/i.test(err.message || "") ? err.message : t("js.signin.passkeyIncomplete"));
  }
});

// ---- forgot password ------------------------------------------------------------
// The reset email goes to the account's address; a username works too. The
// answer is the same whether or not the account exists or has an address.
const forgot = root.querySelector("#forgot");
const forgotRow = root.querySelector("#forgotRow");
let forgotHid = [];

root.querySelector("#forgotBtn").addEventListener("click", () => {
  fail("");
  forgotHid = [pw, oauthBox, passkeyBox, smsBox, root.querySelector("#ssoBox")].filter((el) => !el.hidden);
  for (const el of forgotHid) el.hidden = true;
  forgot.elements.identity.value = pw.elements.identity.value.trim();
  forgot.hidden = false;
  forgot.elements.identity.focus();
});

root.querySelector("#forgotBack").addEventListener("click", () => {
  fail("");
  forgot.hidden = true;
  for (const el of forgotHid) el.hidden = false;
  forgotHid = [];
});

forgot.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  fail("");
  const headers = {};
  try {
    const captcha = await getCaptchaToken("reset_request");
    if (captcha) headers["X-Captcha-Token"] = captcha;
  } catch (err) {
    fail(err.message || t("js.captcha.incomplete"));
    return;
  }
  const button = forgot.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const r = await post("/request-password-reset-by-identity", { identity: forgot.elements.identity.value.trim() }, headers);
    if (r.status === 429) return fail(t("js.tooMany"));
    if (isCaptchaFailure(r)) return fail(t("js.captcha.checkFailed"));
    if (r.status >= 500) return fail(t("js.oidc.finishFailed"));
    note(t("js.forgot.sent"));
  } finally {
    button.disabled = false;
  }
});

// ---- single sign-on of an organization (home-realm discovery) ----------------
// An address at a verified domain of an organization with a connection is sent to
// that organization's identity provider. The provider's answer comes back to this
// page as a one-time code, which is exchanged for the ordinary sign-in token.
const ssoBox = root.querySelector("#ssoBox");
const ssoNote = root.querySelector("#ssoNote");
const ssoBtn = root.querySelector("#ssoBtn");
let ssoRoute = null;
let ssoFor = "";

function ssoShow(route) {
  ssoRoute = route;
  ssoBox.hidden = !route;
  const pwField = pw.elements.password.closest("label");
  const pwButton = pw.querySelector("button");
  const required = !!(route && route.required);
  pwField.hidden = required;
  pw.elements.password.required = !required;
  pwButton.hidden = required;
  if (!route) return;
  ssoNote.textContent = t(required ? "js.sso.required" : "js.sso.available");
  ssoBtn.textContent = fmt("js.sso.continueWith", { provider: route.name || "SSO" });
}

function ssoGo() {
  if (!ssoRoute) return;
  const back = window.location.pathname + window.location.search;
  window.location.assign("/api/sso/start?connection=" + encodeURIComponent(ssoRoute.connection) +
    "&returnTo=" + encodeURIComponent(back) + "&login_hint=" + encodeURIComponent(ssoFor));
}

async function ssoDiscover() {
  const identity = pw.elements.identity.value.trim();
  if (identity === ssoFor) return;
  ssoFor = identity;
  ssoShow(null);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(identity)) return;
  try {
    const res = await fetch("/api/sso/discover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: identity }),
    });
    const body = await res.json().catch(() => ({}));
    // only for the accounts this page signs in (the organizations' member collection)
    if (identity === ssoFor && body && body.sso && (!body.collection || body.collection === collection)) ssoShow(body);
  } catch (e) { /* the ordinary sign-in stays */ }
}

pw.elements.identity.addEventListener("change", ssoDiscover);
pw.elements.identity.addEventListener("blur", ssoDiscover);
ssoBtn.addEventListener("click", ssoGo);

// back from the provider: a code to exchange, or the reason it did not work
async function ssoReturn() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("sso_code");
  const err = params.get("sso_error");
  if (!code && !err) return false;
  params.delete("sso_code");
  params.delete("sso_error");
  const rest = params.toString();
  window.history.replaceState(null, "", window.location.pathname + (rest ? "?" + rest : ""));
  if (err) {
    const known = ["email_unverified", "linked_elsewhere", "address_lapsed", "no_account", "other_browser", "expired"];
    fail(t(err === "not_fresh" ? "js.oidc.notFresh" : known.indexOf(err) >= 0 ? "js.sso.err." + err : "js.sso.failed"));
    return false;
  }
  const res = await fetch("/api/sso/exchange", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Claviger-Sign-In": requestID },
    body: JSON.stringify({ code }),
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 200 && body.token) { await finish(body.token); return true; }
  if (res.status === 401 && secondFactor(body)) return true;
  fail(t("js.sso.failed"));
  return false;
}

(async () => {
  try {
    if (await ssoReturn()) return;
  } catch (e) { fail(t("js.sso.failed")); }
  try {
    const client = new PasskeysClient({ baseUrl: window.location.origin, collection });
    const methods = await client.methods();
    captchaCfg = methods.captcha || null;
    const passwordOn = !methods.password || methods.password.enabled !== false;
    pw.hidden = !passwordOn;
    forgotRow.hidden = !passwordOn; signupSetup(passwordOn);
    const smsOn = !!(methods.smsOtp && methods.smsOtp.enabled);
    if (smsOn) {
      smsBox.hidden = false;
      root.querySelector("#smsOr").hidden = !passwordOn; smsConsentSetup(methods.smsOtp);
      const hint = root.dataset.loginHint || "";
      if (/^\+?[0-9][0-9 ().-]{6,}$/.test(hint)) {
        smsPhone.elements.phone.value = hint;
        if (passwordOn) pw.elements.identity.value = "";
      }
    }
    const oauthOn = renderOAuth(methods);
    // after the page is drawn: the provider's answer may show a message or ask for the password
    try {
      if (await oauthReturn(methods)) return;
    } catch (e) { fail(t("js.oidc.oauthReturnFailed")); }
    if (window.PublicKeyCredential && methods.webauthn && methods.webauthn.enabled) {
      passkeyBox.hidden = false;
      if (!passwordOn) {
        pw.hidden = false;
        pw.elements.password.closest("label").hidden = true;
        pw.elements.password.required = false;
        pw.querySelector("button").hidden = true;
      }
    }
    if (pw.hidden && passkeyBox.hidden && !oauthOn && !smsOn) fail(t("js.oidc.noMethod"));
  } catch (err) {
    pw.hidden = false;
  }
})();
`

const consentJS = `// the strings of the page, in the language the server negotiated (the JSON data block in the head)
let MESSAGES = {};
try { MESSAGES = JSON.parse(document.getElementById("i18n").textContent); } catch (e) { /* English keys show */ }
const t = (key) => (Object.prototype.hasOwnProperty.call(MESSAGES, key) ? MESSAGES[key] : key);

const root = document.getElementById("app");
const requestID = root.dataset.request;
const statusEl = root.querySelector("#status");
const buttons = root.querySelectorAll("button");

async function decide(allow) {
  buttons.forEach((b) => { b.disabled = true; });
  const res = await fetch("/oidc/consent", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ authRequestID: requestID, allow }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.redirect) {
    statusEl.textContent = body.message || t("js.oidc.decisionFailed");
    statusEl.hidden = false;
    buttons.forEach((b) => { b.disabled = false; });
    return;
  }
  window.location.assign(body.redirect);
}

root.querySelector("#allow").addEventListener("click", () => decide(true));
root.querySelector("#deny").addEventListener("click", () => decide(false));
`
