package oidc

// keepJS is appended to loginJS (see assetver.go), so it shares the page's
// helpers. When the account that signed in is due for deletion the server
// refuses with a token to keep it (apis/erasure_pending.go). Signing in does not
// cancel a deletion: the person has to say so. It borrows the box that asks
// about connecting a provider.
const keepJS = `
// ---- an account that is due for deletion ------------------------------------------
function askKeep(body) {
  const due = body && body.data && body.data.erasure;
  if (!due || due.code !== "pending_erasure" || !due.keepToken) return false;
  const shown = [pw, totp, smsBox, oauthBox, passkeyBox, root.querySelector("#ssoBox")].filter((el) => !el.hidden);
  for (const el of shown) el.hidden = true;
  fail("");
  const box = root.querySelector("#linkBox");
  const yes = root.querySelector("#linkYes");
  const no = root.querySelector("#linkNo");
  const skip = no.textContent;
  const done = (say, text) => {
    box.hidden = true;
    no.textContent = skip;
    for (const el of shown) el.hidden = false;
    oauthList.querySelectorAll("button").forEach((b) => { b.disabled = false; });
    say(text);
  };
  const date = new Date(due.until).toLocaleDateString(document.documentElement.lang || undefined, { dateStyle: "long" });
  root.querySelector("#linkAsk").textContent = fmt("js.oidc.dueAsk", { date });
  yes.textContent = t("js.oidc.dueKeep");
  no.textContent = t("js.oidc.dueLeave");
  yes.onclick = async () => {
    yes.disabled = no.disabled = true;
    try {
      const res = await fetch("/api/account-deletion/keep", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: due.keepToken }),
      });
      if (res.ok) done(note, t("js.oidc.dueKept"));
      else done(fail, t("js.oidc.dueFailed"));
    } catch (e) {
      done(fail, t("js.oidc.dueFailed"));
    } finally {
      yes.disabled = no.disabled = false;
    }
  };
  no.onclick = () => done(note, fmt("js.oidc.dueStays", { date }));
  box.hidden = false;
  yes.focus();
  return true;
}
`
