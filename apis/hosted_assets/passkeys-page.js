import { PasskeysClient, ceremonyKind, ceremonyDomain } from "/api/passkeys-client.js";

// the strings of the page, in the language the server negotiated (see the JSON data block in the head)
let MESSAGES = {};
try { MESSAGES = JSON.parse(document.getElementById("i18n").textContent); } catch (e) { /* English keys show */ }
const t = (key, args) => {
  const msg = Object.prototype.hasOwnProperty.call(MESSAGES, key) ? MESSAGES[key] : key;
  return msg.replace(/\{(\w+)\}/g, (m, k) => (args && k in args ? args[k] : m));
};

const COLLECTION = new URLSearchParams(location.search).get("collection") || "users";
const STORAGE_KEY = "pb_passkeys_auth_" + COLLECTION;
const BASE_URL = location.origin;

const $ = (id) => document.getElementById(id);

// Where a message goes: next to the form it is about, and the fields of that form
// point at it (aria-describedby) and are marked invalid. No place given: the
// general message area at the top.
const PLACES = {
  login: { box: "loginMsg", fields: ["identity"] },
  password: { box: "pwMsg", fields: ["pwEmail", "pwPass"] },
  recovery: { box: "recoveryMsg", fields: ["recoveryEmail"] },
};
const ALL_FIELDS = ["identity", "pwEmail", "pwPass", "recoveryEmail"];

function showMsg(text, kind, place) {
  const boxes = ["msg"].concat(Object.values(PLACES).map((p) => p.box));
  for (const id of boxes) $(id).textContent = "";
  for (const id of ALL_FIELDS) {
    $(id).removeAttribute("aria-invalid");
    $(id).removeAttribute("aria-describedby");
  }
  if (!text) return;
  const where = PLACES[place];
  const box = $(where ? where.box : "msg");
  const div = document.createElement("div");
  div.className = "msg " + (kind || "ok");
  // an error interrupts the screen reader, a confirmation waits its turn
  div.setAttribute("role", kind === "err" ? "alert" : "status");
  div.textContent = text;
  box.appendChild(div);
  if (where && kind === "err") {
    for (const id of where.fields) {
      $(id).setAttribute("aria-invalid", "true");
      $(id).setAttribute("aria-describedby", where.box);
    }
  }
}
// The session lives in localStorage; when storage is blocked it lasts until the page closes.
let memoryAuth = null;
function loadAuth() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "null"); } catch (e) { return memoryAuth; }
}
function saveAuth(v) {
  memoryAuth = v || null;
  try {
    if (v) localStorage.setItem(STORAGE_KEY, JSON.stringify(v));
    else localStorage.removeItem(STORAGE_KEY);
  } catch (e) { /* storage blocked */ }
}
// ---- optional captcha (auth-methods "captcha") --------------------------
// The provider script is loaded ONLY when the collection requires a captcha
// for the action being performed, and never otherwise.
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
      el.src = src; el.async = true;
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
    await new Promise((r) => grecaptcha.ready(r));
    return grecaptcha.execute(cfg.siteKey, { action });
  }
  const api = cfg.provider === "turnstile" ? window.turnstile : cfg.provider === "hcaptcha" ? window.hcaptcha : window.grecaptcha;
  if (cfg.provider === "recaptchaV2") await new Promise((r) => grecaptcha.ready(r));
  const box = $("captchaBox");
  box.hidden = false;
  box.textContent = "";
  const holder = document.createElement("div");
  box.appendChild(holder);
  return new Promise((resolve, reject) => {
    const done = (fn, v) => { box.hidden = true; box.textContent = ""; fn(v); };
    api.render(holder, {
      sitekey: cfg.siteKey,
      action: cfg.provider === "turnstile" ? action : undefined,
      callback: (token) => done(resolve, token),
      "error-callback": () => done(reject, new Error(t("js.captcha.failed"))),
      "expired-callback": () => done(reject, new Error(t("js.captcha.expired"))),
    });
  });
}

function client() {
  const auth = loadAuth();
  return new PasskeysClient({
    getCaptchaToken,
    baseUrl: BASE_URL,
    collection: COLLECTION,
    authToken: auth ? auth.token : null,
    // a step-up replaces the token; keep the stored session in step
    onToken: (token) => {
      const cur = loadAuth();
      if (cur) saveAuth({ token, record: cur.record });
    },
  });
}

let autofillAbort = null;

// Conditional UI: the identity input carries autocomplete="username webauthn",
// so when the collection allows usernameless sign-in the browser offers saved
// passkeys right in the field. Picking one signs in with no typing.
async function startAutofill() {
  if (autofillAbort) return;
  try {
    if (!window.PublicKeyCredential || !PublicKeyCredential.isConditionalMediationAvailable) return;
    if (!(await PublicKeyCredential.isConditionalMediationAvailable())) return;
    autofillAbort = new AbortController();
    const result = await client().autofillLogin(autofillAbort.signal);
    autofillAbort = null;
    saveAuth({ token: result.token, record: result.record });
    render();
    showMsg(t("js.passkeys.signedIn"), "ok");
    $("btnRegister").focus();
  } catch (e) {
    autofillAbort = null;
    if (e && e.name === "AbortError") return;
    // autofill is best effort: stay quiet and leave the manual button working
  }
}

function stopAutofill() {
  if (autofillAbort) { autofillAbort.abort(); autofillAbort = null; }
}

async function setupMethods() {
  try {
    const methods = await client().methods();
    captchaCfg = (methods && methods.captcha) || null;
    const wa = (methods && methods.webauthn) || {};
    if (wa.passkeyOnly) {
      // no password to fall back on: offer the emailed link instead
      $("pwHint").hidden = true;
      $("pwForm").hidden = true;
      $("recovery").hidden = false;
    }
    if (wa.discoverable) startAutofill();
  } catch (e) {
    // leave the defaults in place
  }
}

async function sendRecovery() {
  showMsg("");
  try {
    await client().requestReset($("recoveryEmail").value);
    showMsg(t("js.passkeys.linkOnItsWay"), "ok", "recovery");
  } catch (e) {
    showMsg(t("js.passkeys.sendFailed", { error: e.message }), "err", "recovery");
  }
}

// A browser that cannot use the passkey domain of this collection (no related
// origins): say so plainly and put the other ways to sign in in front of the
// person, focused. Returns true when it handled the error.
function unsupportedDomain(e, place) {
  if (ceremonyKind(e) !== "unsupported-domain") return false;
  showMsg(t("js.passkeys.unsupportedDomain", { domain: ceremonyDomain(e) }) + " " + t("js.passkeys.unsupportedDomainHint"), "err", place);
  if (place !== "login") return true;
  if (!$("recovery").hidden) {
    // a passkey-only collection: the emailed link is the other way in
    $("recoveryForm").hidden = false;
    $("linkRecovery").setAttribute("aria-expanded", "true");
    $("recoveryEmail").focus();
  } else {
    $("pwForm").hidden = false;
    $("linkPasswordLogin").setAttribute("aria-expanded", "true");
    $("pwEmail").focus();
  }
  return true;
}

async function loginWithPasskey() {
  showMsg("");
  stopAutofill();
  try {
    const result = await client().login($("identity").value.trim());
    saveAuth({ token: result.token, record: result.record });
    render();
    showMsg(t("js.passkeys.signedIn"), "ok");
    $("btnRegister").focus();
  } catch (e) {
    if (unsupportedDomain(e, "login")) return;
    showMsg(t("js.passkeys.loginFailed", { error: e.message }), "err", "login");
  }
}

async function passwordLogin() {
  showMsg("");
  try {
    const headers = { "Content-Type": "application/json" };
    const captcha = await getCaptchaToken("login");
    if (captcha) headers["X-Captcha-Token"] = captcha;
    const res = await fetch(BASE_URL + "/api/collections/" + encodeURIComponent(COLLECTION) + "/auth-with-password", {
      method: "POST",
      headers,
      body: JSON.stringify({ identity: $("pwEmail").value.trim(), password: $("pwPass").value }),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.message || ("HTTP " + res.status));
    saveAuth({ token: body.token, record: body.record });
    render();
    showMsg(t("js.passkeys.signedInRegister"), "ok");
    $("btnRegister").focus();
  } catch (e) {
    showMsg(t("js.passkeys.passwordFailed", { error: e.message }), "err", "password");
  }
}

// askProof shows a small inline form for the proof a new passkey needs: the
// current password (masked) and, for an account with an authenticator app, its
// code. It never uses window.prompt, which would show the password in clear.
// fields are the names the server asked for ("password", "totpCode"); message
// is the server's own wording of what is missing or wrong. It resolves with
// the typed values, or null when the person goes back.
function askProof(fields, message) {
  return new Promise((resolve) => {
    const old = $("proofForm");
    if (old) old.remove();

    const form = document.createElement("form");
    form.id = "proofForm";
    const add = (node) => { form.appendChild(node); return node; };
    const field = (id, labelText, attrs) => {
      const label = add(document.createElement("label"));
      label.htmlFor = id;
      label.textContent = labelText;
      const input = add(document.createElement("input"));
      input.id = id;
      input.required = true;
      for (const [k, v] of Object.entries(attrs)) input.setAttribute(k, v);
      return input;
    };

    const intro = add(document.createElement("p"));
    intro.textContent = t("js.passkeys.proofIntro");
    const msg = add(document.createElement("div"));
    msg.className = "msg err";
    msg.setAttribute("role", "alert");
    msg.textContent = message || "";

    const inputs = {};
    if (fields.includes("password")) {
      inputs.password = field("proofPassword", t("js.passwordLabel"), { type: "password", autocomplete: "current-password" });
    }
    if (fields.includes("totpCode")) {
      inputs.totpCode = field("proofTotp", t("js.totpLabel"), { type: "text", inputmode: "numeric", autocomplete: "one-time-code", autocapitalize: "off", spellcheck: "false" });
    }

    const go = add(document.createElement("button"));
    go.type = "submit";
    go.textContent = t("js.passkeys.proofSubmit");
    const back = add(document.createElement("button"));
    back.type = "button";
    back.className = "secondary";
    back.textContent = t("js.passkeys.proofBack");

    const done = (value) => { form.remove(); resolve(value); };
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const out = {};
      for (const [k, input] of Object.entries(inputs)) out[k] = input.value.trim();
      done(out);
    });
    back.addEventListener("click", () => done(null));

    $("btnRegister").after(form);
    Object.values(inputs)[0].focus();
  });
}

async function registerPasskey() {
  showMsg("");
  try {
    const friendly = prompt(t("js.passkeys.namePrompt")) || "";
    // a passkey needs proof beyond the session (M3): the password unless you just
    // signed in, and the code of an authenticator app. The server says which, in
    // its own words, and the person types it in a masked form.
    const proof = {};
    let stepUpFailed = false;
    for (let attempt = 0; ; attempt++) {
      try {
        await client().register(friendly, proof);
        break;
      } catch (e) {
        const data = (e && e.response && e.response.data) || {};
        if (data.passkey && data.passkey.code === "passkey_step_up_required" && attempt < 3 && !stepUpFailed) {
          // an account that has a passkey proves itself with one first: it may have
          // no password at all (SSO, code or SCIM accounts). The password form stays
          // the fallback when the server also offers it.
          try {
            await client().stepUp();
            continue;
          } catch (stepErr) {
            if (!data.password) throw stepErr;
            stepUpFailed = true;
          }
        }
        const fields = ["password", "totpCode"].filter((f) => data[f]);
        if (!fields.length || attempt >= 3) throw e;
        const answer = await askProof(fields, data[fields[0]].message || e.message);
        if (!answer) throw e;
        Object.assign(proof, answer);
      }
    }
    showMsg(t("js.passkeys.registered"), "ok");
    loadCredentials();
  } catch (e) {
    if (sessionDead(e)) return;
    if (ceremonyKind(e) === "unsupported-domain") return showMsg(t("js.passkeys.unsupportedDomain", { domain: ceremonyDomain(e) }) + " " + t("js.passkeys.unsupportedDomainHint"), "err");
    showMsg(t("js.passkeys.registerFailed", { error: e.message }), "err");
  }
}

// sessionDead handles an API error that means the stored session is no longer accepted (a passkey
// reset rotates the token key): drop it and show the sign-in form. It returns true when it did, so
// the caller returns instead of reporting a failure in a UI that is no longer signed in.
function sessionDead(e) {
  if (!e || e.status !== 401) return false;
  saveAuth(null);
  render(); // render() does not reload credentials without a session
  setupMethods();
  showMsg(t("js.passkeys.sessionEnded"), "info");
  return true;
}

async function loadCredentials() {
  const ul = $("creds");
  ul.textContent = "";
  try {
    const list = await client().list();
    const items = Array.isArray(list) ? list : (list.items || []);
    if (!items.length) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = t("js.passkeys.none");
      ul.appendChild(li);
      return;
    }
    for (const c of items) {
      const li = document.createElement("li");
      const meta = document.createElement("div");
      meta.className = "meta";
      const name = document.createElement("div");
      name.textContent = c.name || t("js.passkeys.unnamed");
      const sub = document.createElement("small");
      sub.textContent = (c.created ? t("js.passkeys.created", { date: c.created }) : "") +
        (c.lastUsed ? " · " + t("js.passkeys.lastUsed", { date: c.lastUsed }) : " · " + t("js.passkeys.neverUsed")) +
        (c.signCount !== undefined ? " · " + t("js.passkeys.uses", { count: c.signCount }) : "");
      meta.appendChild(name);
      meta.appendChild(sub);

      const renameBtn = document.createElement("button");
      renameBtn.className = "secondary";
      renameBtn.textContent = t("js.passkeys.rename");
      renameBtn.onclick = async () => {
        const newName = prompt(t("js.passkeys.newName"), c.name || "");
        if (!newName) return;
        try { await client().rename(c.id, newName); loadCredentials(); }
        catch (e) { if (!sessionDead(e)) showMsg(t("js.passkeys.renameFailed", { error: e.message }), "err"); }
      };

      const delBtn = document.createElement("button");
      delBtn.className = "secondary";
      delBtn.textContent = t("js.passkeys.delete");
      delBtn.onclick = async () => {
        if (!confirm(t("js.passkeys.confirmDelete"))) return;
        try { await client().remove(c.id); loadCredentials(); }
        catch (e) { if (!sessionDead(e)) showMsg(t("js.passkeys.deleteFailed", { error: e.message }), "err"); }
      };

      li.appendChild(meta);
      li.appendChild(renameBtn);
      li.appendChild(delBtn);
      ul.appendChild(li);
    }
  } catch (e) {
    if (sessionDead(e)) return;
    showMsg(t("js.passkeys.loadFailed", { error: e.message }), "err");
  }
}

function render() {
  const auth = loadAuth();
  if (auth && auth.record) {
    $("anon").hidden = true;
    $("authed").hidden = false;
    $("me").textContent = auth.record.email || auth.record.id;
    loadCredentials();
  } else {
    $("anon").hidden = false;
    $("authed").hidden = true;
  }
}

$("btnLogin").addEventListener("click", loginWithPasskey);
$("btnPwLogin").addEventListener("click", passwordLogin);
$("btnRegister").addEventListener("click", registerPasskey);
function reveal(buttonId, panelId, focusId) {
  $(buttonId).addEventListener("click", () => {
    $(panelId).hidden = false;
    $(buttonId).setAttribute("aria-expanded", "true");
    $(focusId).focus();
  });
}
reveal("linkPasswordLogin", "pwForm", "pwEmail");
reveal("linkRecovery", "recoveryForm", "recoveryEmail");
$("linkLogout").addEventListener("click", () => { saveAuth(null); showMsg(""); render(); setupMethods(); $("identity").focus(); });
$("btnRecovery").addEventListener("click", sendRecovery);

if (!window.PublicKeyCredential) {
  showMsg(t("js.passkeys.unsupported"), "err");
}
render();
if (!loadAuth()) setupMethods();
