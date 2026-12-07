package oidc

// smsConsentJS is appended to loginJS (see assetver.go), so it shares the page's
// helpers: t, fmt and root. It always shows the carrier opt-in consent line at
// the phone field; the server fills senderName with the app name when the
// collection sets none. The Terms and Privacy links (smsOtp options) are added
// only when set, and only for https (http for localhost).
const smsConsentJS = `
// ---- opt-in consent at the phone field ------------------------------------------
function smsConsentSetup(cfg) {
  const box = root.querySelector("#smsConsent");
  const sender = (cfg.senderName || "").trim();
  root.querySelector("#smsConsentText").textContent =
    fmt("js.sms.consent", { button: t("js.sms.send"), sender });
  for (const [sel, u] of [["#smsTerms", cfg.termsUrl], ["#smsPrivacy", cfg.privacyUrl]]) {
    const a = root.querySelector(sel);
    let ok = false;
    try {
      const x = new URL(u || "");
      ok = !x.username && !x.password && (x.protocol === "https:" ||
        (x.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(x.hostname)));
    } catch (e) { /* not a URL */ }
    if (ok) { a.href = u; a.hidden = false; }
  }
  box.hidden = false;
}
`
