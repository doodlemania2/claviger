// The page /account/delete: prove who you are, press the button, go back to
// the app. The server decides every step; this script only shows it.
import { el, t } from "/orgs/assets/auth.js";
import { helpers, withCeremony, ceremonyKind } from "/api/passkeys-client.js";

const root = document.getElementById("app");
const $ = (id) => root.querySelector("#" + id);
const request = root.dataset.request;

function say(text, kind) {
  const s = $("status");
  s.textContent = text || "";
  s.className = "msg " + (kind || "err");
  s.setAttribute("role", kind === "ok" ? "status" : "alert");
  s.hidden = !text;
}

const KNOWN = {
  gone: t("js.erase.gone"),
  other_browser: t("js.erase.otherBrowser"),
  wrong_account: t("js.erase.wrongAccount"),
  stale_login: t("js.erase.staleLogin"),
  provider: t("js.erase.provider"),
  passkey: t("js.erase.passkey"),
  password: t("js.erase.password"),
  code: t("js.erase.code"),
  code_mail: t("js.erase.codeMail"),
  kept_recently: t("js.erase.keptRecently"),
  older_proof: t("js.erase.olderProof"),
  proof_expired: t("js.erase.proofExpired"),
  rate_limited: t("js.erase.rateLimited"),
  last_guardian: t("js.erase.lastGuardian"),
  last_owner: t("js.erase.lastOwner"),
  no_email: t("js.erase.noEmail"),
  erasure_active: t("js.erase.active"),
  account_kept: t("js.erase.kept"),
};

async function call(path, body) {
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.assign({ request }, body || {})),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) return data;
    return { failed: (data.data && data.data.code) || "error" };
  } catch (e) {
    return { failed: "error" };
  }
}

function hideAll() {
  for (const id of ["prove", "confirm", "cancel", "back"]) $(id).hidden = true;
}

function fail(code) {
  say(KNOWN[code] || t("js.erase.failed"));
  if (code === "gone" || code === "other_browser") hideAll();
}

let busy = false;

// one action at a time; the buttons come back unless the page moved on
async function run(fn) {
  if (busy) return;
  busy = true;
  say("");
  const buttons = [...root.querySelectorAll("button")];
  buttons.forEach((b) => { b.disabled = true; });
  try {
    await fn();
  } finally {
    busy = false;
    buttons.forEach((b) => { b.disabled = false; });
  }
}

function providerButtons(box, list) {
  box.replaceChildren(...list.map((p) =>
    el("button", { type: "button", class: "secondary", onclick: () => run(() => leave(p.name)) }, t("js.oidc.continueWith", { provider: p.label }))));
}

function show(v) {
  hideAll();
  $("who").textContent = v.account || "";
  $("who").hidden = !v.account;
  $("cancel").hidden = false;

  if (v.step === "prove") {
    $("prove").hidden = false;
    $("passkey").hidden = !v.passkey;
    $("pw").hidden = !v.password;
    $("codeSend").hidden = !v.code;
    $("code").hidden = true;
    providerButtons($("providers"), v.providers);
    if (!v.passkey && !v.password && !v.code && !v.providers.length) say(t("js.erase.noProof"));
    return;
  }

  $("confirm").hidden = false;
  $("plan").textContent = v.coolDown ? t("js.erase.planCoolDown") : v.newPasskey ? t("js.erase.planNewPasskey") : v.email ? t("js.erase.planEmail")
    : v.days > 0 ? t("js.erase.planGrace", { days: v.days }) : t("js.erase.planNow");
  $("disconnect").hidden = !v.disconnect.length;
  providerButtons($("disconnectButtons"), v.disconnect);
}

async function step(path, body) {
  const v = await call(path, body);
  if (v.failed) return fail(v.failed);
  show(v);
}

async function leave(provider) {
  const v = await call("/api/account-deletion/provider", { provider });
  if (v.failed) return fail(v.failed);
  location.assign(v.url);
}

async function passkey() {
  const begin = await call("/api/account-deletion/passkey/begin");
  if (begin.failed) return fail(begin.failed);
  const publicKey = helpers.decodePublicKeyOptions(begin.options.publicKey || begin.options);
  let cred;
  try {
    cred = await withCeremony(publicKey, () => navigator.credentials.get({ publicKey }));
  } catch (err) {
    if (ceremonyKind(err) !== "cancelled") fail("passkey");
    return;
  }
  await step("/api/account-deletion/passkey/finish", Object.assign({ sessionToken: begin.sessionToken }, helpers.encodeAssertion(cred)));
}

function finished(v) {
  hideAll();
  $("who").hidden = true;

  if (v.result === "failed") fail(v.code);
  else if (v.result === "cancelled") say(t("js.erase.cancelled"), "ok");
  else if (v.state === "confirm_email") say(t("js.erase.checkEmail"), "ok");
  else if (v.state === "scheduled") say(t("js.erase.scheduled"), "ok");
  else if (v.result === "deleted") say(t("js.erase.deleted"), "ok");
  else say(t("js.erase.processing"), "ok");

  if (!v.url) return;
  // a browser may want a tap before it opens an app: the link stays
  $("return").href = v.url;
  $("back").hidden = false;
  // a failure has something to read first
  if (v.result !== "failed") location.replace(v.url);
}

async function end(path) {
  const v = await call(path);
  if (v.failed === "proof_expired") {
    await step("/api/account-deletion/state");
    return fail("proof_expired");
  }
  if (v.failed) return fail(v.failed);
  finished(v);
}

$("passkey").addEventListener("click", () => run(passkey));
$("delete").addEventListener("click", () => run(() => end("/api/account-deletion/confirm")));
$("cancel").addEventListener("click", () => run(() => end("/api/account-deletion/cancel")));
$("pw").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = $("pw").elements.password;
  const password = input.value;
  input.value = "";
  run(() => step("/api/account-deletion/password", { password }));
});

$("codeSend").addEventListener("click", () => run(async () => {
  const v = await call("/api/account-deletion/code/send");
  if (v.failed) return fail(v.failed);
  $("code").hidden = false;
  say(t("js.erase.codeSent"), "ok");
  $("code").elements.code.focus();
}));
$("code").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = $("code").elements.code;
  const code = input.value.trim();
  input.value = "";
  run(async () => {
    const v = await call("/api/account-deletion/code", { code });
    if (v.failed) return fail(v.failed);
    show(v);
  });
});

// back from the provider with "#oauth2=<state>"
const answer = new URLSearchParams(location.hash.slice(1)).get("oauth2");
if (answer) history.replaceState(null, "", location.pathname + location.search);

run(async () => {
  if (!answer) return step("/api/account-deletion/state");
  const v = answer === "expired" ? { failed: "provider" } : await call("/api/oauth2-same-window/erasure", { state: answer });
  if (!v.failed) return show(v);
  await step("/api/account-deletion/state");
  fail(v.failed);
});
