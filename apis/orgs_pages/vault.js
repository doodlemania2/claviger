// The author vault page (#86, 86-6 stage 2): set up, unlock, write and read the
// signed-in person's own vault notes of one org. Everything is encrypted and
// decrypted here with Web Crypto (vaultcrypto.js). The server is only given
// ciphertext and wrapped keys: never a note, the vault key, the passkey's PRF
// output or the recovery key. Nothing secret is kept after the page closes;
// the vault key lives in memory only while the vault is unlocked.
import { session, el, api, t, createCaptcha, initSignIn, when } from "/orgs/assets/auth.js";
import * as vc from "/orgs/assets/vaultcrypto.js";
import { PasskeysClient, helpers, ceremonyKind, ceremonyDomain } from "/api/passkeys-client.js";

const root = document.getElementById("app");
const collection = root.dataset.collection;
const slug = root.dataset.slug;
const $ = (id) => root.querySelector("#" + id);
const sections = ["notEnabled", "enroll", "unlock", "notes"];
const captcha = createCaptcha($("captchaBox"));
const IDLE_MS = 5 * 60 * 1000;

// me: the signed-in person; status: GET /api/pastoral-vault; vk: the vault key
// while unlocked; pending: the keys being enrolled, not yet sent
// gen counts wipes: an async step that started before a wipe() drops its result.
const state = { me: null, status: null, vk: null, pending: null, prf: "unknown", idle: 0, rekey: false, gen: 0 };

function say(text, kind) {
  const s = $("vstatus");
  s.textContent = text || "";
  s.className = "msg " + (kind || "err");
  s.hidden = !text;
  if (text && kind !== "ok") s.focus();
}

function show(name) {
  for (const s of sections) $(s).hidden = s !== name;
  $("loading").hidden = true;
  $("prfInfo").hidden = !state.prfMessage || name === "notEnabled";
}

function ctx(extra) {
  return Object.assign({ orgId: state.status.org, userId: state.me.id }, extra || {});
}

function noteCtx(noteId) {
  return { keyId: state.status.keyId, collectionId: state.status.collectionId, noteId };
}

function working(on) {
  for (const b of root.querySelectorAll("button")) b.disabled = on;
}

// ---- session ----------------------------------------------------------------

// clearRecoveryKey forgets the recovery key the page showed: the variable and
// the printed copy and the retyped copy in the DOM.
function clearRecoveryKey() {
  delete state.rk;
  $("rkCode").textContent = "";
  $("rkRetype").value = "";
}

// wipe drops everything secret the page holds: the vault key, the recovery key,
// the opened note texts and the draft. Called on lock, on a conflict and when
// the page is hidden.
function wipe() {
  state.gen++;
  if (state.vk) state.vk.fill(0);
  state.vk = null;
  if (state.pending && state.pending.vk) state.pending.vk.fill(0);
  state.pending = null;
  clearRecoveryKey();
  $("noteList").textContent = "";
  $("noteText").value = "";
  $("unlockKey").value = "";
}

function lock(announce) {
  wipe();
  clearTimeout(state.idle);
  if (state.status && state.status.enrolled) {
    show("unlock");
    prepareUnlock();
    if (announce) say(t("js.vault.locked"), "ok");
  }
}

function touch() {
  clearTimeout(state.idle);
  if (state.vk) state.idle = setTimeout(() => lock(true), IDLE_MS);
}

function signOut() {
  wipe();
  session.clear();
  location.reload();
}

function stepUpRequired(r) {
  return r.status === 403 && r.body && r.body.data && r.body.data.passkey && r.body.data.passkey.code === "passkey_step_up_required";
}

function passkeyClient() {
  return new PasskeysClient({ baseUrl: window.location.origin, collection, authToken: session.get(), onToken: (tok) => session.set(tok) });
}

// authed runs a request with the session token; when the server wants a fresh
// passkey it runs the step-up prompt once and tries again.
async function authed(run) {
  let r = await run(session.get());
  if (!stepUpRequired(r)) return r;
  try {
    await passkeyClient().stepUp();
  } catch (e) {
    if (ceremonyKind(e) === "unsupported-domain") say(t("js.passkeys.unsupportedDomain", { domain: ceremonyDomain(e) }) + " " + t("js.passkeys.unsupportedDomainHint") + " " + t("js.passkeys.otherBrowserSignIn"));
    else say(t("js.vault.stepUpFailed"));
    return r;
  }
  return run(session.get());
}

function errorText(r) {
  const b = r.body || {};
  if (b.data) {
    for (const v of Object.values(b.data)) if (v && v.message) return v.message;
  }
  return b.message || String(r.status);
}

// ---- PRF ------------------------------------------------------------------------

async function detectPrf() {
  state.prf = await vc.prfSupport();
  state.prfMessage = "";
  if (!vc.webauthnAvailable()) state.prfMessage = t("js.vault.prfNoWebAuthn");
  else if (state.prf === "no") state.prfMessage = t("js.vault.prfNoSupport");
  $("prfInfo").textContent = state.prfMessage;
  const usable = state.prf !== "no" && vc.webauthnAvailable();
  for (const id of ["prfAdd", "prfNew"]) $(id).hidden = !usable;
}

function prfProblem(e) {
  if (e && e.code === "noprf") say(t("js.vault.prfNoSupport"));
  else if (e && e.code === "foreign") say(t("js.vault.prfForeign"));
  else if (ceremonyKind(e) === "unsupported-domain") say(t("js.passkeys.unsupportedDomain", { domain: ceremonyDomain(e) }) + " " + t("js.passkeys.unsupportedDomainHint") + " " + t("js.passkeys.otherBrowserSignIn"));
  else if (e && e.name === "NotAllowedError") say(t("js.vault.prfDeclined"));
  else say(t("js.vault.prfFailed", { error: (e && e.message) || "" }));
}

// askProof shows a small inline form for the proof a new passkey needs: the
// current password (masked) and, for an account with an authenticator app, its
// code. It never uses window.prompt, which would show the password in clear.
// fields are the names the server asked for; message is the server's own
// wording. It resolves with the typed values, or null when the person goes back.
function askProof(fields, message) {
  return new Promise((resolve) => {
    const old = $("proofForm");
    if (old) old.remove();

    const inputs = {};
    const rows = [];
    if (fields.includes("password")) {
      inputs.password = el("input", { id: "proofPassword", type: "password", autocomplete: "current-password", required: true });
      rows.push(el("label", { for: "proofPassword" }, t("js.passwordLabel"), inputs.password));
    }
    if (fields.includes("totpCode")) {
      inputs.totpCode = el("input", { id: "proofTotp", type: "text", inputmode: "numeric", autocomplete: "one-time-code", autocapitalize: "off", spellcheck: "false", required: true });
      rows.push(el("label", { for: "proofTotp" }, t("js.totpLabel"), inputs.totpCode));
    }

    const done = (value) => { form.remove(); resolve(value); };
    const form = el("form", {
      id: "proofForm",
      class: "stack",
      onsubmit: (ev) => {
        ev.preventDefault();
        const out = {};
        for (const [k, input] of Object.entries(inputs)) out[k] = input.value.trim();
        done(out);
      },
    },
    el("p", null, t("js.passkeys.proofIntro")),
    el("p", { class: "msg err", role: "alert" }, message || ""),
    rows,
    el("button", { type: "submit" }, t("js.passkeys.proofSubmit")),
    el("button", { type: "button", class: "secondary", onclick: () => done(null) }, t("js.passkeys.proofBack")));

    $("vstatus").after(form);
    Object.values(inputs)[0].focus();
  });
}

// registerPrfPasskey makes a new passkey with the PRF extension asked for at
// creation (hardware keys need that), through the same routes as the passkeys
// page. It returns the new credential id.
async function registerPrfPasskey() {
  const client = passkeyClient();
  const beginOnce = (proof) => client._fetch(client._path() + "/register-begin", { method: "POST", body: JSON.stringify(proof) });
  // adding a passkey needs proof beyond the session (TDP-1047 M3): a fresh passkey,
  // or the password and the code of an authenticator app. A person who has a
  // passkey is asked for it first (one tap); otherwise, or when that fails, the
  // password and code are typed into a masked form.
  const proof = {};
  let triedStepUp = false;
  let begin;
  for (let attempt = 0; ; attempt++) {
    try {
      begin = await beginOnce(proof);
      break;
    } catch (e) {
      const data = (e && e.response && e.response.data) || {};
      const stepUp = data.passkey && data.passkey.code === "passkey_step_up_required";
      const fields = ["password", "totpCode"].filter((f) => data[f]);
      if ((!stepUp && !fields.length) || attempt >= 4) throw e;
      if (!triedStepUp && (stepUp || (state.status.credentialIds || []).length)) {
        triedStepUp = true;
        try {
          await client.stepUp();
          continue;
        } catch (e2) {
          if (stepUp) throw e2; // nothing else can prove this account
        }
      }
      if (!fields.length) throw e;
      const answer = await askProof(fields, data[fields[0]].message || e.message);
      if (!answer) throw Object.assign(new Error("declined"), { name: "NotAllowedError" });
      Object.assign(proof, answer);
    }
  }
  let publicKey = begin.options || begin.publicKey || begin;
  if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
  publicKey = helpers.decodePublicKeyOptions(publicKey);
  publicKey.extensions = Object.assign({}, publicKey.extensions, { prf: {} });
  const cred = await helpers.withCeremony(publicKey, () => navigator.credentials.create({ publicKey }));
  const att = helpers.encodeAttestation(cred);
  // the server needs only prf.enabled; a PRF output is key material and never
  // leaves the page (none is asked for here, this guards a later "eval")
  const prfOut = att.clientExtensionResults && att.clientExtensionResults.prf;
  if (prfOut) att.clientExtensionResults.prf = { enabled: !!prfOut.enabled };
  await client._fetch(client._path() + "/register-finish", {
    method: "POST",
    body: JSON.stringify(Object.assign({ sessionToken: begin.sessionToken, name: t("js.vault.passkeyName") }, att)),
  });
  return vc.b64u.enc(new Uint8Array(cred.rawId));
}

// prfSlot asks a passkey for its PRF output and seals vk under it. With
// makeNew it first makes a passkey for the purpose.
async function prfSlot(vk, makeNew) {
  let credentialId = "";
  if (makeNew) credentialId = await registerPrfPasskey();
  const own = state.status.credentialIds || [];
  const got = await vc.prfAssert(state.status.org, credentialId || "", own);
  // a passkey of another account would give an output that opens nothing of ours
  if (!credentialId && !own.includes(got.credentialId)) {
    got.output.fill(0);
    throw Object.assign(new Error("foreign"), { code: "foreign" });
  }
  const wrap = await vc.wrapVaultKey(vk, got.output, "prf", ctx({ credentialId: got.credentialId }));
  got.output.fill(0);
  return { prfWrap: wrap, prfCredentialId: got.credentialId };
}

// ---- enrollment and a new recovery key -----------------------------------------------

function startEnroll(rekey) {
  state.rekey = rekey;
  state.pending = null;
  $("rkBox").hidden = true;
  $("rkForm").hidden = true;
  $("prfBox").hidden = true;
  $("finish").hidden = true;
  $("rkMake").hidden = false;
  $("rkCancel").hidden = !rekey;
  show("enroll");
}

async function makeRecoveryKey() {
  state.rk = await vc.newRecoveryKey();
  $("rkCode").textContent = state.rk;
  $("rkBox").hidden = false;
  $("rkForm").hidden = false;
  $("rkMake").hidden = true;
  $("rkRetype").value = "";
  $("rkRetype").focus();
}

// The person types the key back, and the page proves it by sealing the vault
// key under what they typed and opening it again. Only then can enrollment finish.
async function checkRecoveryKey(ev) {
  ev.preventDefault();
  let typed, shown;
  try {
    typed = await vc.parseRecoveryKey($("rkRetype").value);
    shown = await vc.parseRecoveryKey(state.rk);
  } catch (e) {
    return say(t("js.vault.recoveryBad"));
  }
  if (typed.length !== shown.length || typed.some((b, i) => b !== shown[i])) return say(t("js.vault.recoveryMismatch"));

  const gen = state.gen;
  const rekey = state.rekey;
  const vk = rekey ? state.vk : vc.randomBytes(32);
  let recoveryWrap, back;
  try {
    recoveryWrap = await vc.wrapVaultKey(vk, typed, "recovery", ctx());
    back = await vc.unwrapVaultKey(recoveryWrap, typed, "recovery", ctx());
  } catch (e) {
    return say(e && e.code === "badid" ? t("js.vault.badId") : t("js.vault.recoveryWrong"));
  }
  // the page was hidden meanwhile: wipe() reset it, so drop this result
  if (state.gen !== gen) {
    if (!rekey) vk.fill(0); // a fresh key; on re-key vk is the live vault key
    if (back) back.fill(0);
    return;
  }
  if (back.length !== vk.length || back.some((b, i) => b !== vk[i])) return say(t("js.vault.recoveryWrong"));
  back.fill(0);

  const keep = state.rekey && state.status.prfWrap && state.status.prfCredentialPresent;
  state.pending = {
    vk, recoveryWrap,
    prfWrap: keep ? state.status.prfWrap : "", prfCredentialId: keep ? state.status.prfCredentialId : "",
  };
  say(t("js.vault.recoveryVerified"), "ok");
  $("rkForm").hidden = true;
  $("prfBox").hidden = state.rekey;
  $("finish").hidden = false;
  detectPrf();
}

async function addPrfToPending(makeNew) {
  working(true);
  try {
    const p = state.pending;
    const slot = await prfSlot(p.vk, makeNew);
    if (state.pending !== p) return; // wiped while waiting
    Object.assign(p, slot);
    say(t("js.vault.prfOk"), "ok");
  } catch (e) {
    prfProblem(e);
  } finally {
    working(false);
  }
}

async function finishEnroll() {
  const p = state.pending;
  if (!p) return;
  working(true);
  try {
    // expect: the version this page saw. Empty means "I am enrolling": the server refuses it when a vault exists
    const body = {
      org: state.status.org, recoveryWrap: p.recoveryWrap, prfWrap: p.prfWrap, prfCredentialId: p.prfCredentialId,
      expect: state.rekey ? state.status.version || "" : "",
    };
    const r = await authed((tok) => api("/api/pastoral-vault", { method: "PUT", body, token: tok }));
    if (state.pending !== p) return; // wiped while the PUT ran: p.vk is zeroed
    if (r.status === 409) return conflict();
    if (!r.ok) return say(t("js.vault.saveFailed", { error: errorText(r) }));
    state.status = r.body;
    state.vk = p.vk;
    state.pending = null;
    clearRecoveryKey();
    await enterNotes();
    // after entering: enterNotes clears the status line, which would wipe this confirmation at once
    if ($("vstatus").hidden) say(t("js.vault.enrolled"), "ok");
  } finally {
    working(false);
  }
}

// ---- unlock ------------------------------------------------------------------------

function prepareUnlock() {
  const s = state.status;
  const prfReady = !!s.prfWrap && s.prfCredentialPresent && state.prf !== "no" && vc.webauthnAvailable();
  $("unlockPrf").hidden = !prfReady;
  if (s.prfWrap && !s.prfCredentialPresent) say(t("js.vault.prfDead"), "ok");
  $("unlockKey").value = "";
}

async function unlockWithPasskey() {
  working(true);
  try {
    const s = state.status;
    const gen = state.gen;
    const got = await vc.prfAssert(s.org, s.prfCredentialId);
    const vk = await vc.unwrapVaultKey(s.prfWrap, got.output, "prf", ctx({ credentialId: s.prfCredentialId }));
    got.output.fill(0);
    if (state.gen !== gen) return vk.fill(0);
    state.vk = vk;
    await enterNotes();
  } catch (e) {
    if (e && e.code === "decrypt") say(t("js.vault.prfWrongKey"));
    else if (e && e.code === "badid") say(t("js.vault.badId"));
    else prfProblem(e);
  } finally {
    working(false);
  }
}

async function unlockWithRecovery(ev) {
  ev.preventDefault();
  working(true);
  try {
    let key;
    try {
      key = await vc.parseRecoveryKey($("unlockKey").value);
    } catch (e) {
      return say(t("js.vault.recoveryBad"));
    }
    const gen = state.gen;
    let vk;
    try {
      vk = await vc.unwrapVaultKey(state.status.recoveryWrap, key, "recovery", ctx());
    } catch (e) {
      key.fill(0);
      return say(e && e.code === "badid" ? t("js.vault.badId") : t("js.vault.recoveryWrong"));
    }
    key.fill(0);
    $("unlockKey").value = "";
    if (state.gen !== gen) return vk.fill(0);
    state.vk = vk;
    await enterNotes();
  } finally {
    working(false);
  }
}

// ---- notes ----------------------------------------------------------------------------

async function enterNotes() {
  say("");
  show("notes");
  const s = state.status;
  const wantPasskey = s.enrolled && (!s.prfWrap || !s.prfCredentialPresent) && state.prf !== "no" && vc.webauthnAvailable();
  $("prfAdd2").hidden = !wantPasskey;
  $("prfNew2").hidden = !wantPasskey;
  touch();
  await loadNotes();
}

async function loadNotes() {
  const list = $("noteList");
  list.textContent = "";
  const s = state.status;
  if (!s.collection) return list.append(el("li", { class: "muted" }, t("js.vault.notesEmpty")));
  const filter = `vault = true && org = "${s.org}" && author = "${state.me.id}"`;
  const r = await api("/api/collections/" + encodeURIComponent(s.collection) + "/records?perPage=200&sort=-created&filter=" + encodeURIComponent(filter), { token: session.get() });
  if (!r.ok) return say(t("js.vault.loadFailed"));
  const items = r.body.items || [];
  if (!items.length) return list.append(el("li", { class: "muted" }, t("js.vault.notesEmpty")));
  for (const rec of items) list.append(noteRow(rec));
}

function noteRow(rec) {
  const text = el("pre", { hidden: true });
  const open = el("button", { type: "button", class: "secondary" }, t("js.vault.open"));
  const del = el("button", { type: "button", class: "secondary" }, t("js.vault.delete"));
  open.addEventListener("click", async () => {
    touch();
    if (!text.hidden) {
      text.hidden = true;
      text.textContent = "";
      open.textContent = t("js.vault.open");
      return;
    }
    try {
      text.textContent = await vc.openNote(state.vk, rec.body, noteCtx(rec.id));
      text.hidden = false;
      open.textContent = t("js.vault.hide");
    } catch (e) {
      say(e && e.code === "badid" ? t("js.vault.badId") : t("js.vault.openFailed"));
    }
  });
  del.addEventListener("click", async () => {
    touch();
    if (!window.confirm(t("js.vault.deleteConfirm"))) return;
    const r = await api("/api/collections/" + encodeURIComponent(state.status.collection) + "/records/" + encodeURIComponent(rec.id), { method: "DELETE", token: session.get() });
    if (!r.ok) return say(t("js.vault.saveFailed", { error: errorText(r) }));
    say(t("js.vault.deleted"), "ok");
    await loadNotes();
  });
  return el("li", { class: "note" }, el("strong", {}, t("js.vault.noteFrom", { date: when(rec.created) })), el("div", {}, open, del), text);
}

async function saveNote(ev) {
  ev.preventDefault();
  touch();
  const text = $("noteText").value;
  const bytes = new TextEncoder().encode(text).length;
  if (!text.trim()) return say(t("js.vault.emptyNote"));
  if (bytes > state.status.plaintextMax) return say(t("js.vault.tooLong", { max: state.status.plaintextMax }));
  working(true);
  try {
    // the server refuses a ciphertext that happens to look like text (about one in a million): seal again
    for (let attempt = 0; attempt < 3; attempt++) {
      const id = vc.newNoteId();
      const vk = state.vk;
      const body = await vc.sealNote(vk, text, noteCtx(id));
      if (state.vk !== vk) return; // locked while sealing
      const r = await api("/api/collections/" + encodeURIComponent(state.status.collection) + "/records", {
        method: "POST", token: session.get(),
        body: { id, org: state.status.org, author: state.me.id, visibility: "private", sealed: true, vault: true, body },
      });
      if (r.ok) {
        $("noteText").value = "";
        say(t("js.vault.saved"), "ok");
        return await loadNotes();
      }
      if (!(r.body && r.body.data && r.body.data.body)) return say(t("js.vault.saveFailed", { error: errorText(r) }));
    }
    say(t("js.vault.saveFailed", { error: "" }));
  } finally {
    working(false);
  }
}

async function addPasskeyToVault(makeNew) {
  working(true);
  try {
    const vk = state.vk;
    const slot = await prfSlot(vk, makeNew);
    if (state.vk !== vk) return; // locked while waiting for the passkey
    const body = Object.assign({ org: state.status.org, recoveryWrap: state.status.recoveryWrap, expect: state.status.version || "" }, slot);
    const r = await authed((tok) => api("/api/pastoral-vault", { method: "PUT", body, token: tok }));
    if (state.vk !== vk) return;
    if (r.status === 409) return conflict();
    if (!r.ok) return say(t("js.vault.saveFailed", { error: errorText(r) }));
    state.status = r.body;
    $("prfAdd2").hidden = true;
    $("prfNew2").hidden = true;
    say(t("js.vault.prfOk"), "ok");
  } catch (e) {
    prfProblem(e);
  } finally {
    working(false);
  }
}

// conflict: the server refused a write because the vault changed since this page
// loaded (another tab or device). Nothing was written. Drop everything held in
// memory, read the current state and say so; never retry with the old state.
async function conflict() {
  wipe();
  await load();
  say(t("js.vault.conflict"));
}

// ---- start --------------------------------------------------------------------------------

async function load() {
  say("");
  $("loading").hidden = false;
  await detectPrf();
  const r = await api("/api/pastoral-vault?org=" + encodeURIComponent(slug), { token: session.get() });
  $("loading").hidden = true;
  if (r.status === 401) return signOut();
  if (r.status === 404) return show("notEnabled");
  if (!r.ok) return say(t("js.vault.loadFailed"));
  state.status = r.body;
  if (!state.status.enrolled) return startEnroll(false);
  show("unlock");
  prepareUnlock();
}

async function enter(token) {
  const refreshed = await api("/api/collections/" + encodeURIComponent(collection) + "/auth-refresh", { method: "POST", token });
  if (!refreshed.ok) {
    session.clear();
    return false;
  }
  session.set(refreshed.body.token);
  state.me = refreshed.body.record;
  $("signin").hidden = true;
  $("main").hidden = false;
  if (!vc.cryptoAvailable()) {
    show("notEnabled");
    say(t("js.vault.cryptoMissing"));
    return true;
  }
  await load();
  return true;
}

$("signout").addEventListener("click", signOut);
$("rkMake").addEventListener("click", makeRecoveryKey);
$("rkPrint").addEventListener("click", () => window.print());
$("rkForm").addEventListener("submit", checkRecoveryKey);
$("prfAdd").addEventListener("click", () => addPrfToPending(false));
$("prfNew").addEventListener("click", () => addPrfToPending(true));
$("finish").addEventListener("click", finishEnroll);
$("unlockPrf").addEventListener("click", unlockWithPasskey);
$("unlockForm").addEventListener("submit", unlockWithRecovery);
$("noteForm").addEventListener("submit", saveNote);
$("lock").addEventListener("click", () => lock(true));
$("newKey").addEventListener("click", () => startEnroll(true));
$("prfAdd2").addEventListener("click", () => addPasskeyToVault(false));
$("prfNew2").addEventListener("click", () => addPasskeyToVault(true));
$("rkCancel").addEventListener("click", () => {
  state.gen++; // a re-key step still awaiting must not show Finish afterwards
  state.pending = null;
  clearRecoveryKey();
  say("");
  show("notes");
});
// pagehide must also change what is shown: after a back-forward cache restore the
// page is not reloaded, so a visible notes screen would have no key left.
window.addEventListener("pagehide", () => {
  lock(false);
  if (state.status && !state.status.enrolled) startEnroll(false);
});
root.addEventListener("click", touch);
root.addEventListener("keydown", touch);

(async () => {
  const tok = session.get();
  if (tok && (await enter(tok))) return;
  $("signin").hidden = false;
  await initSignIn({
    root: $("signin"), collection, captcha,
    onToken: async (newTok) => {
      session.set(newTok);
      if (!(await enter(newTok))) say(t("js.admin.signInFailed"));
    },
  });
})();
