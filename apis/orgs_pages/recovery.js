// The recovery page of the person (#83): type the code staff gave you, then
// create a passkey through the ordinary passkey reset routes. Nothing here
// stores the code or the reset token in the browser's storage. The one exception
// is the link for another browser, shown (and copied on request) only when this
// browser cannot use the passkey domain: it holds the reset token, so it is a
// bearer link, short-lived (30 minutes) and single use, and it may reach the
// clipboard and the history of the second browser.
import { el, api, t } from "/orgs/assets/auth.js";
import { helpers } from "/api/passkeys-client.js";

const root = document.getElementById("app");
const panels = {
  enter: root.querySelector("#enter"),
  enroll: root.querySelector("#enroll"),
  done: root.querySelector("#done"),
  report: root.querySelector("#report"),
};
const statusEl = root.querySelector("#rstatus");

let resetToken = "";
let collection = "";

function show(name) {
  for (const [k, p] of Object.entries(panels)) p.hidden = k !== name;
}

function say(text, kind) {
  statusEl.textContent = text || "";
  statusEl.className = "msg " + (kind || "err");
  statusEl.hidden = !text;
}

// ---- the code --------------------------------------------------------------
const form = root.querySelector("#codeForm");

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  say("");
  const r = await api("/api/recovery/redeem", { body: { code: form.elements.code.value } });
  if (r.status === 429) return say(t("js.tooMany"));
  if (!r.ok || !r.body.token) return say(t("js.recovery.failed"));
  resetToken = r.body.token;
  collection = r.body.collection;
  form.elements.code.value = "";
  show("enroll");
  root.querySelector("#enrollBtn").focus();
});

// ---- the passkey -----------------------------------------------------------
root.querySelector("#enrollBtn").addEventListener("click", async () => {
  say("");
  if (!window.PublicKeyCredential) return say(t("js.recovery.unsupported"));
  const base = "/api/collections/" + encodeURIComponent(collection);
  try {
    // an account with an authenticator app needs one of its codes here (M2);
    // the field is optional for everyone else
    const totpCode = root.querySelector("#totpCode").value.trim();
    const payload = { token: resetToken };
    if (totpCode) payload.totpCode = totpCode;
    const begin = await api(base + "/confirm-passkey-reset/begin", { body: payload });
    if (begin.status === 429) return say(t("js.tooMany"));
    if (!begin.ok) {
      // a wrong or missing code is the server's own message; keep the form so the person can retry
      const d = begin.body && begin.body.data && begin.body.data.totpCode;
      const m = (d && d.message) || "";
      return say(begin.status === 400 && m ? m : t("js.recovery.enrollFailed"));
    }
    let publicKey = begin.body.options;
    if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
    publicKey = helpers.decodePublicKeyOptions(publicKey);
    const cred = await helpers.withCeremony(publicKey, () => navigator.credentials.create({ publicKey }));
    const name = root.querySelector("#deviceName").value.trim() || t("js.recovery.defaultDevice");
    const fin = await api(base + "/confirm-passkey-reset/finish", {
      body: Object.assign({ token: resetToken, sessionToken: begin.body.sessionToken, name }, helpers.encodeAttestation(cred)),
    });
    if (!fin.ok) throw new Error("finish");
  } catch (err) {
    if (helpers.ceremonyKind(err) === "unsupported-domain") {
      // this browser cannot use the passkey domain: the person finishes in another one
      // the code is already spent; the hosted passkey reset page takes the same reset token,
      // so the link below is the way on in another browser (the token stays in this page only)
      const box = root.querySelector("#otherBrowser");
      const link = location.origin + "/auth/confirm-passkey-reset/" + encodeURIComponent(resetToken);
      root.querySelector("#otherLink").value = link;
      // begin spent the authenticator or backup code, if one was typed: the other browser asks again
      root.querySelector("#newCodeNote").hidden = !root.querySelector("#totpCode").value.trim();
      box.hidden = false;
      const copy = root.querySelector("#copyLink");
      copy.hidden = !(navigator.clipboard && navigator.clipboard.writeText);
      copy.onclick = async () => {
        try {
          await navigator.clipboard.writeText(link);
          root.querySelector("#copied").textContent = t("js.passkeys.linkCopied");
        } catch (e) {
          root.querySelector("#copied").textContent = "";
        }
      };
      return say(t("js.passkeys.unsupportedDomain", { domain: helpers.ceremonyDomain(err) }) + " " + t("js.passkeys.unsupportedDomainHint"));
    }
    return say(t("js.recovery.enrollFailed"));
  }
  resetToken = "";
  // a success after an earlier refusal: the bearer link is spent, so it leaves the page
  root.querySelector("#otherLink").value = "";
  root.querySelector("#otherBrowser").hidden = true;
  root.querySelector("#totpCode").value = "";
  root.querySelector("#doneText").textContent = t("js.recovery.enrolled");
  // /passkeys defaults to "users"; send the person to the collection the code belongs to
  if (collection) root.querySelector("#signInLink").href = "/passkeys?collection=" + encodeURIComponent(collection);
  show("done");
});

// ---- "this was not me" -----------------------------------------------------
root.querySelector("#reportBtn").addEventListener("click", async () => {
  say("");
  const m = /report=([^&]+)/.exec(location.hash);
  const r = m ? await api("/api/recovery/report", { body: { token: decodeURIComponent(m[1]) } }) : { ok: false };
  if (!r.ok) return say(t("js.recovery.reportFailed"));
  history.replaceState(null, "", location.pathname);
  root.querySelector("#report").replaceChildren(el("p", { class: "msg ok", role: "status" }, t("js.recovery.reported")));
});

// ---- which panel -----------------------------------------------------------
(function start() {
  const hash = location.hash || "";
  if (/^#report=/.test(hash)) return show("report");
  const m = /^#code=(.+)$/.exec(hash);
  if (m) {
    form.elements.code.value = decodeURIComponent(m[1]);
    // the fragment is not needed any more; keep it out of the history
    history.replaceState(null, "", location.pathname);
  }
  show("enter");
  form.elements.code.focus();
})();
