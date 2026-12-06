package oidc

// signupJS is appended to loginJS (see assetver.go), so it shares the page's
// helpers: t, fmt, fail, note, post, finish, secondFactor and the captcha loader.
// Nothing in it runs unless the server rendered the sign-up form (#155).
const signupJS = `
// ---- create an account (#155) -------------------------------------------------
// The account is created through the ordinary records API, so the collection's
// create rule, field validation, hooks, rate limit and sign-up captcha all apply.
// The page then signs in with the new password and finishes the authorize request
// like the password form does. The page shows one generic message for every
// failure (taken address, refused by a domain rule), but success versus that
// message still tells a visitor whether an address can be registered, so it is
// an oracle. It is bounded by the rate limit and the sign-up captcha (see
// docs/oidc.md), not removed.
const signupForm = root.querySelector("#signup");
const signupRow = root.querySelector("#signupRow");
let signupHid = [];

// the link is shown only where the password form is (and was rendered at all)
function signupSetup(passwordOn) {
  if (signupRow) signupRow.hidden = !passwordOn;
}

function signupClose() {
  fail("");
  signupForm.hidden = true;
  for (const el of signupHid) el.hidden = false;
  signupHid = [];
}

function signupError(r) {
  if (isCaptchaFailure(r)) return t("js.captcha.checkFailed");
  if (r.status === 429) return t("js.tooMany");
  const d = (r.body && r.body.data) || {};
  if (d.password) {
    const min = parseInt(signupForm.dataset.minpw, 10);
    return min > 0 ? fmt("js.signup.passwordMin", { min: String(min) }) : t("js.signup.passwordRule");
  }
  if (d.passwordConfirm) return t("js.signup.mismatch");
  if (d.email && d.email.code === "validation_is_email") return t("js.signup.badEmail");
  return t("js.signup.failed");
}

async function signupRun() {
  const f = signupForm.elements;
  const email = f.email.value.trim();
  const password = f.password.value;
  const headers = {};
  try {
    const captcha = await getCaptchaToken("signup");
    if (captcha) headers["X-Captcha-Token"] = captcha;
  } catch (err) {
    return fail(err.message || t("js.captcha.incomplete"));
  }

  const data = { email, password, passwordConfirm: f.passwordConfirm.value };
  const nameField = f.namedItem("name");
  if (nameField && nameField.value.trim()) data.name = nameField.value.trim();
  const created = await post("/records", data, headers);
  if (created.status !== 200) return fail(signupError(created));

  // the verification email (the ID token says email_verified=false until it is confirmed)
  if (signupForm.dataset.verify) {
    try { await post("/request-verification", { email }); } catch (e) { /* the account exists; the email can be asked for later */ }
  }

  const loginHeaders = {};
  try {
    const captcha = await getCaptchaToken("login");
    if (captcha) loginHeaders["X-Captcha-Token"] = captcha;
  } catch (err) {
    signupDone(email);
    return fail(err.message || t("js.captcha.incomplete"));
  }
  const signedIn = await post("/auth-with-password", { identity: email, password }, loginHeaders);
  if (signedIn.status === 200 && signedIn.body.token) return finish(signedIn.body.token);
  if (signedIn.status === 401 && signedIn.body && signedIn.body.mfaId) {
    signupForm.hidden = true;
    if (secondFactor(signedIn.body)) return;
  }
  // created, but this sign-in did not complete (for example the collection wants a verified address first)
  signupDone(email);
  note(t("js.signup.created"));
}

// back to the sign-in form with the new account's address filled in
function signupDone(email) {
  signupClose();
  pw.elements.identity.value = email;
  signupForm.reset();
}

if (signupForm) {
  root.querySelector("#signupBtn").addEventListener("click", () => {
    fail("");
    signupHid = [pw, oauthBox, passkeyBox, smsBox, root.querySelector("#ssoBox")].filter((el) => !el.hidden);
    for (const el of signupHid) el.hidden = true;
    const typed = pw.elements.identity.value.trim();
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(typed)) signupForm.elements.email.value = typed;
    signupForm.hidden = false;
    signupForm.elements.email.focus();
  });
  root.querySelector("#signupBack").addEventListener("click", signupClose);
  signupForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    fail("");
    const f = signupForm.elements;
    if (f.password.value !== f.passwordConfirm.value) return fail(t("js.signup.mismatch"));
    const button = signupForm.querySelector("button[type=submit]");
    button.disabled = true;
    try { await signupRun(); } finally { button.disabled = false; }
  });
}
`
