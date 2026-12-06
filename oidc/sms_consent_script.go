package oidc

// smsConsentJS is appended to loginJS (see assetver.go), so it shares the page's
// helpers: t, fmt and root. It shows the carrier opt-in consent line and the
// Terms and Privacy links at the phone field (set per collection in the smsOtp
// options). Nothing is shown unless the collection sets one of the three.
const smsConsentJS = `
// ---- opt-in consent at the phone field ------------------------------------------
function smsConsentSetup(cfg) {
  const box = root.querySelector("#smsConsent");
  const links = [["#smsTerms", cfg.termsUrl], ["#smsPrivacy", cfg.privacyUrl]];
  if (!cfg.senderName && !links.some(([, u]) => u)) return;
  const sender = cfg.senderName || "";
  root.querySelector("#smsConsentText").textContent = sender
    ? fmt("js.sms.consent", { button: t("js.sms.send"), sender }) : "";
  for (const [sel, u] of links) {
    const a = root.querySelector(sel);
    if (/^https?:\/\//i.test(u || "")) { a.href = u; a.hidden = false; }
  }
  box.hidden = false;
}
`
