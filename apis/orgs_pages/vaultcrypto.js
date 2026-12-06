// The cryptography of the author vault (#86, 86-6 stage 2). Web Crypto only:
// no library, no primitive of our own. The scheme is written out in
// docs/pastoral-notes.md ("The author vault").
//
//   vault key (VK)        32 random bytes, made in the browser.
//   recovery key (RK)     20 random bytes plus a 2-byte check, printed as 36
//                         Crockford base32 characters.
//   slot                  VK sealed with AES-256-GCM under a key from
//                         HKDF-SHA-256(ikm = RK or the WebAuthn PRF output,
//                         salt = 16 random bytes, info = a fixed label). The
//                         slot is "salt.iv.ciphertext", base64url.
//   content key (CEK)     32 random bytes per note save; the note is sealed
//                         under it with AES-256-GCM, the CEK under VK with
//                         AES-256-GCM. Both bind their ids as authenticated data.
//   envelope              clv1.<keyId>.<wrapIV>.<wrappedCEK>.<iv>.<ciphertext>
//
// Nothing here talks to the server, and nothing here is DOM code, so a test
// can import it in Node.

const LABEL = "claviger/vault/v1";
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RK_KEY_BYTES = 20;
const RK_CHECK_BYTES = 2;

export const b64u = {
  enc(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new VaultError("format");
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  },
};

// A VaultError has a code the page turns into a message: format, check,
// decrypt, noprf.
export class VaultError extends Error {
  constructor(code, detail) {
    super(code + (detail ? ": " + detail : ""));
    this.code = code;
  }
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function cryptoAvailable() {
  return !!(globalThis.crypto && crypto.subtle && crypto.getRandomValues);
}

// ---- the recovery key ----------------------------------------------------

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function toBase32(bytes) {
  let bits = 0, acc = 0, out = "";
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(acc >> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD[(acc << (5 - bits)) & 31];
  return out;
}

function fromBase32(text) {
  let bits = 0, acc = 0;
  const out = [];
  for (const ch of text) {
    const v = CROCKFORD.indexOf(ch);
    if (v < 0) throw new VaultError("format");
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((acc >> (bits - 8)) & 255);
      bits -= 8;
      acc &= (1 << bits) - 1;
    }
  }
  // the bits after the last whole byte are zero in a key we made
  if (acc !== 0) throw new VaultError("check");
  return new Uint8Array(out);
}

// newRecoveryKey returns the printable code (XXXX-XXXX-... in 9 groups).
export async function newRecoveryKey() {
  const key = randomBytes(RK_KEY_BYTES);
  const check = (await sha256(key)).slice(0, RK_CHECK_BYTES);
  const all = new Uint8Array(RK_KEY_BYTES + RK_CHECK_BYTES);
  all.set(key);
  all.set(check, RK_KEY_BYTES);
  return toBase32(all).match(/.{1,4}/g).join("-");
}

// parseRecoveryKey reads what a person typed (any case, spaces or hyphens,
// O for 0, I or L for 1) and returns the 20 key bytes. It throws VaultError
// "format" for a wrong length or character and "check" for a typing mistake.
export async function parseRecoveryKey(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (clean.length !== 36) throw new VaultError("format");
  const all = fromBase32(clean);
  const key = all.slice(0, RK_KEY_BYTES);
  const check = (await sha256(key)).slice(0, RK_CHECK_BYTES);
  for (let i = 0; i < RK_CHECK_BYTES; i++) {
    if (all[RK_KEY_BYTES + i] !== check[i]) throw new VaultError("check");
  }
  return key;
}

// ---- slots: the vault key sealed under the recovery key or a PRF output ----

async function slotKey(secret, salt, kind) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(LABEL + "|slot-key|" + kind) },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

// The AAD fields are joined with "|" and no length prefix, so a field that held
// a "|" could shift a boundary. Every id is checked first. Record and
// collection ids are letters, digits, "_" and "-" (a custom id pattern may use
// capitals); "|" stays out. A credential id is base64url (it may be empty for
// the recovery slot).
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CRED_RE = /^[A-Za-z0-9_-]{0,2048}$/;

function checkId(value, re) {
  if (typeof value !== "string" || !re.test(value)) throw new VaultError("badid");
  return value;
}

function slotAad(kind, ctx) {
  return enc.encode([LABEL, "slot", kind, checkId(ctx.orgId, ID_RE), checkId(ctx.userId, ID_RE), checkId(ctx.credentialId || "", CRED_RE)].join("|"));
}

// wrapVaultKey seals vk under the secret. kind is "recovery" or "prf";
// ctx has orgId, userId and (for prf) credentialId.
export async function wrapVaultKey(vk, secret, kind, ctx) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await slotKey(secret, salt, kind);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: slotAad(kind, ctx) }, key, vk));
  return [b64u.enc(salt), b64u.enc(iv), b64u.enc(ct)].join(".");
}

// unwrapVaultKey opens a slot. It throws VaultError "decrypt" when the secret
// is not the one that sealed it.
export async function unwrapVaultKey(wrap, secret, kind, ctx) {
  const parts = String(wrap).split(".");
  if (parts.length !== 3) throw new VaultError("format");
  const [salt, iv, ct] = parts.map((p) => b64u.dec(p));
  // built before the try: a bad id is "badid", not a failed decrypt
  const aad = slotAad(kind, ctx);
  const key = await slotKey(secret, salt, kind);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct));
  } catch (e) {
    throw new VaultError("decrypt");
  }
}

// ---- notes ----------------------------------------------------------------

function noteIds(ctx) {
  return [checkId(ctx.collectionId, ID_RE), checkId(ctx.noteId, ID_RE), checkId(ctx.keyId, ID_RE)];
}

function cekAad(ctx) {
  return enc.encode([LABEL, "cek", ...noteIds(ctx)].join("|"));
}

function noteAad(ctx) {
  return enc.encode([LABEL, "note", ...noteIds(ctx)].join("|"));
}

async function vaultCryptoKey(vk) {
  return crypto.subtle.importKey("raw", vk, "AES-GCM", false, ["encrypt", "decrypt"]);
}

// sealNote encrypts text for the note ctx = {keyId, collectionId, noteId} and
// returns the envelope for the body field. Each call makes a new content key.
export async function sealNote(vk, text, ctx) {
  const cekBytes = randomBytes(32);
  const cek = await crypto.subtle.importKey("raw", cekBytes, "AES-GCM", false, ["encrypt"]);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: noteAad(ctx) }, cek, enc.encode(text)));

  const wrapIV = randomBytes(12);
  const wrapped = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: wrapIV, additionalData: cekAad(ctx) }, await vaultCryptoKey(vk), cekBytes));
  cekBytes.fill(0);

  return ["clv1", ctx.keyId, b64u.enc(wrapIV), b64u.enc(wrapped), b64u.enc(iv), b64u.enc(ct)].join(".");
}

// openNote decrypts an envelope. It throws VaultError "decrypt" for a wrong
// key, a changed envelope or an envelope that belongs to another note.
export async function openNote(vk, envelope, ctx) {
  const parts = String(envelope).split(".");
  if (parts.length !== 6 || parts[0] !== "clv1" || parts[1] !== ctx.keyId) throw new VaultError("format");
  const [wrapIV, wrapped, iv, ct] = parts.slice(2).map((p) => b64u.dec(p));
  // built before the try: a bad id is "badid", not a failed decrypt
  const cekAd = cekAad(ctx);
  const noteAd = noteAad(ctx);
  try {
    const cekBytes = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: wrapIV, additionalData: cekAd }, await vaultCryptoKey(vk), wrapped));
    const cek = await crypto.subtle.importKey("raw", cekBytes, "AES-GCM", false, ["decrypt"]);
    cekBytes.fill(0);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: noteAd }, cek, ct);
    return dec.decode(plain);
  } catch (e) {
    throw new VaultError("decrypt");
  }
}

// a record id the server accepts (15 characters, a-z and 0-9), chosen here so
// the ids can be bound into the ciphertext before the note exists
export function newNoteId() {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  // rejection sampling: only bytes below 252 (7 * 36) are used, so every
  // character is equally likely
  const limit = 256 - (256 % alphabet.length);
  let out = "";
  while (out.length < 15) {
    for (const b of randomBytes(32)) {
      if (b < limit && out.length < 15) out += alphabet[b % alphabet.length];
    }
  }
  return out;
}

// ---- WebAuthn PRF ------------------------------------------------------------

export function webauthnAvailable() {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

// prfSupport says what the browser reports: "yes", "no" or "unknown" (older
// browsers cannot be asked; the first try finds out).
export async function prfSupport() {
  if (!webauthnAvailable()) return "no";
  const caps = window.PublicKeyCredential.getClientCapabilities;
  if (typeof caps !== "function") return "unknown";
  try {
    const c = await caps.call(window.PublicKeyCredential);
    if (c && c["extension:prf"] === true) return "yes";
    if (c && c["extension:prf"] === false) return "no";
  } catch (e) { /* fall through */ }
  return "unknown";
}

// prfAssert asks a passkey for its PRF output for this org (one prompt, user
// verification required). With a credentialId it asks that passkey only; else
// with allowIds (the person's own credential ids) it asks those only. It
// throws VaultError "noprf" when the passkey returns no PRF result. The
// challenge is random and never sent anywhere: this is a local unlock, not a
// sign-in.
export async function prfAssert(orgId, credentialId, allowIds) {
  const publicKey = {
    challenge: randomBytes(32),
    userVerification: "required",
    timeout: 120000,
    allowCredentials: (credentialId ? [credentialId] : allowIds || []).map((id) => ({ type: "public-key", id: b64u.dec(id) })),
    extensions: { prf: { eval: { first: enc.encode(LABEL + "|prf|" + orgId) } } },
  };
  const cred = await navigator.credentials.get({ publicKey });
  const ext = cred && cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
  const first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
  if (!first) throw new VaultError("noprf");
  return { output: new Uint8Array(first), credentialId: b64u.enc(new Uint8Array(cred.rawId)) };
}
