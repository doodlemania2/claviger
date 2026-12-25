package apis

// passkeysClientJS is a self-contained ES module that wraps the
// /api/collections/{c}/auth-with-webauthn/* endpoints into a small
// helper attachable to a PocketBase JS SDK instance.
const passkeysClientJS = `// PocketBase Passkeys helper — augments the pocketbase JS SDK with WebAuthn support.
// Drop-in: import { withPasskeys } from '<this-server>/api/passkeys-client.js'

const b64uToBuf = (s) => {
  s = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
};

const bufToB64u = (buf) => {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const decodePublicKeyOptions = (opts) => {
  if (!opts) return opts;
  if (opts.challenge) opts.challenge = b64uToBuf(opts.challenge);
  if (opts.user && opts.user.id) opts.user.id = b64uToBuf(opts.user.id);
  if (Array.isArray(opts.allowCredentials)) {
    opts.allowCredentials = opts.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
  }
  if (Array.isArray(opts.excludeCredentials)) {
    opts.excludeCredentials = opts.excludeCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
  }
  return opts;
};

const encodeAttestation = (cred) => ({
  id: cred.id,
  rawId: bufToB64u(cred.rawId),
  type: cred.type,
  clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  response: {
    attestationObject: bufToB64u(cred.response.attestationObject),
    clientDataJSON: bufToB64u(cred.response.clientDataJSON),
  },
});

const encodeAssertion = (cred) => ({
  id: cred.id,
  rawId: bufToB64u(cred.rawId),
  type: cred.type,
  clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  response: {
    authenticatorData: bufToB64u(cred.response.authenticatorData),
    clientDataJSON: bufToB64u(cred.response.clientDataJSON),
    signature: bufToB64u(cred.response.signature),
    userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
  },
});

// ---- ceremony errors ---------------------------------------------------------
// A passkey can be bound to a domain other than the one that serves the page
// (a collection RP ID, reached through Related Origin Requests). A browser that
// does not support related origins (Firefox) then refuses navigator.credentials
// create/get with a SecurityError. classifyCeremonyError tells that apart from
// a prompt the person cancelled and from every other failure:
//   { kind: "cancelled" }                               NotAllowedError / AbortError
//   { kind: "unsupported-domain", domain: "<rp id>" }   the browser refuses this RP ID
//   { kind: "other" }
// publicKey is the options object given to the browser (create: rp.id, get: rpId).
const rpIdOf = (publicKey) => {
  if (!publicKey) return "";
  const id = publicKey.rpId || (publicKey.rp && publicKey.rp.id) || "";
  return String(id).toLowerCase();
};

const hostMatches = (host, rpId) => host === rpId || host.endsWith("." + rpId);

export function classifyCeremonyError(err, publicKey) {
  const name = err && err.name;
  if (name === "NotAllowedError" || name === "AbortError") return { kind: "cancelled" };
  const message = (err && err.message) || "";
  const refused = name === "SecurityError" || /relying party ID|registrable domain/i.test(message);
  if (!refused) return { kind: "other" };
  const host = (typeof location !== "undefined" && location.hostname ? location.hostname : "").toLowerCase();
  const rpId = rpIdOf(publicKey);
  // an RP ID the page host belongs to is not a domain problem
  if (rpId && host && hostMatches(host, rpId)) return { kind: "other" };
  return { kind: "unsupported-domain", domain: rpId || host };
}

// withCeremony(publicKey, run) awaits run() (a navigator.credentials call) and
// tags a failure with err.ceremony = classifyCeremonyError(err, publicKey).
// The error itself is rethrown unchanged otherwise.
export async function withCeremony(publicKey, run) {
  try {
    return await run();
  } catch (err) {
    try { err.ceremony = classifyCeremonyError(err, publicKey); } catch (e) { /* frozen error */ }
    throw err;
  }
}

// ceremonyKind(err) is the kind withCeremony tagged on an error ("other" when untagged)
export const ceremonyKind = (err) => (err && err.ceremony && err.ceremony.kind) || "other";
export const ceremonyDomain = (err) => (err && err.ceremony && err.ceremony.domain) || "";

export const helpers = { b64uToBuf, bufToB64u, decodePublicKeyOptions, encodeAttestation, encodeAssertion, classifyCeremonyError, withCeremony, ceremonyKind, ceremonyDomain };

export class PasskeysClient {
  constructor({ baseUrl, collection, authToken, onToken, getCaptchaToken, signInRef } = {}) {
    if (!baseUrl) throw new Error("baseUrl is required");
    if (!collection) throw new Error("collection is required");
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.collection = collection;
    this.authToken = authToken || null;
    // called with the replacement token after a successful step-up
    this.onToken = onToken || null;
    // optional async (action) => token, called before the unauthenticated
    // requests that may need a captcha (see auth-methods "captcha"). The token
    // is sent as the X-Captcha-Token header.
    this.getCaptchaToken = getCaptchaToken || null;
    // set by the hosted OpenID Connect page only: the request it signs in for,
    // so that the sign-in counter knows the app (same origin, never needed elsewhere)
    this.signInRef = signInRef || null;
  }

  async _captchaHeaders(action) {
    if (!this.getCaptchaToken) return {};
    const token = await this.getCaptchaToken(action);
    return token ? { "X-Captcha-Token": token } : {};
  }

  _collectionPath() {
    return this.baseUrl + "/api/collections/" + encodeURIComponent(this.collection);
  }

  // methods() returns the collection's auth methods (includes webauthn.discoverable
  // and webauthn.passkeyOnly).
  methods() {
    return this._fetch(this._collectionPath() + "/auth-methods", { method: "GET" });
  }

  // requestReset(email) asks for the emailed passkey recovery link. The server
  // answers 204 whether or not the address is registered.
  async requestReset(email) {
    return this._fetch(this._collectionPath() + "/request-passkey-reset", {
      method: "POST",
      headers: await this._captchaHeaders("reset_request"),
      body: JSON.stringify({ email }),
    });
  }

  setAuthToken(token) { this.authToken = token || null; }

  _path() {
    return this.baseUrl + "/api/collections/" + encodeURIComponent(this.collection) + "/auth-with-webauthn";
  }

  async _fetch(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({}, opts.headers || {});
    if (opts.body !== undefined && !opts.headers["Content-Type"]) {
      opts.headers["Content-Type"] = "application/json";
    }
    if (this.authToken) opts.headers["Authorization"] = this.authToken;
    if (this.signInRef) opts.headers["X-Claviger-Sign-In"] = this.signInRef;
    const res = await fetch(path, opts);
    const text = await res.text();
    let body = null;
    if (text) { try { body = JSON.parse(text); } catch (e) { body = text; } }
    if (!res.ok) {
      const err = new Error((body && body.message) || ("HTTP " + res.status));
      err.status = res.status;
      err.response = body;
      throw err;
    }
    return body;
  }

  async login(identity) {
    if (!identity) throw new Error("identity is required");
    const begin = await this._fetch(this._path() + "/login-begin", {
      method: "POST",
      headers: await this._captchaHeaders("passkey_login"),
      body: JSON.stringify({ identity }),
    });
    let publicKey = begin.options || begin.publicKey || begin;
    // go-webauthn wraps the options in { publicKey: {...} } — unwrap it.
    if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
    publicKey = decodePublicKeyOptions(publicKey);
    const cred = await withCeremony(publicKey, () => navigator.credentials.get({ publicKey }));
    return this._fetch(this._path() + "/login-finish", {
      method: "POST",
      body: JSON.stringify(Object.assign(
        { identity, sessionToken: begin.sessionToken },
        encodeAssertion(cred),
      )),
    });
  }

  // autofillLogin() runs a usernameless sign-in through the browser's
  // conditional UI (an <input autocomplete="username webauthn"> offers the
  // saved passkeys). It resolves once the user picks one, and rejects with an
  // AbortError if the signal is aborted. Needs webauthn.discoverable on the
  // collection and a browser with conditional mediation.
  async autofillLogin(signal) {
    const begin = await this._fetch(this._path() + "/login-begin-discoverable", {
      method: "POST",
      body: JSON.stringify({}),
    });
    let publicKey = begin.options || begin.publicKey || begin;
    if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
    publicKey = decodePublicKeyOptions(publicKey);
    const cred = await withCeremony(publicKey, () => navigator.credentials.get({ publicKey, mediation: "conditional", signal }));
    return this._fetch(this._path() + "/login-finish-discoverable", {
      method: "POST",
      body: JSON.stringify(Object.assign(
        { sessionToken: begin.sessionToken },
        encodeAssertion(cred),
      )),
    });
  }

  // stepUp() proves a fresh passkey assertion for the signed-in user and
  // switches this client (and the onToken callback) to the replacement token.
  // Gated actions, such as deleting a passkey, require one made in the last
  // few minutes.
  async stepUp() {
    const begin = await this._fetch(this._path() + "/step-up-begin", { method: "POST" });
    let publicKey = begin.options || begin.publicKey || begin;
    if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
    publicKey = decodePublicKeyOptions(publicKey);
    const cred = await withCeremony(publicKey, () => navigator.credentials.get({ publicKey }));
    const res = await this._fetch(this._path() + "/step-up-finish", {
      method: "POST",
      body: JSON.stringify(Object.assign(
        { sessionToken: begin.sessionToken },
        encodeAssertion(cred),
      )),
    });
    if (res && res.token) {
      this.authToken = res.token;
      if (this.onToken) this.onToken(res.token);
    }
    return res;
  }

  // proof is the optional re-authentication a second passkey, or any passkey on
  // a TOTP-enrolled account, needs: { password, totpCode }.
  async register(name, proof) {
    const begin = await this._fetch(this._path() + "/register-begin", {
      method: "POST",
      body: JSON.stringify(proof || {}),
    });
    let publicKey = begin.options || begin.publicKey || begin;
    if (publicKey && publicKey.publicKey) publicKey = publicKey.publicKey;
    publicKey = decodePublicKeyOptions(publicKey);
    const cred = await withCeremony(publicKey, () => navigator.credentials.create({ publicKey }));
    return this._fetch(this._path() + "/register-finish", {
      method: "POST",
      body: JSON.stringify(Object.assign(
        { sessionToken: begin.sessionToken, name: name || "" },
        encodeAttestation(cred),
      )),
    });
  }

  list() {
    return this._fetch(this._path() + "/credentials", { method: "GET" });
  }

  rename(credentialId, newName) {
    return this._fetch(this._path() + "/credentials/" + encodeURIComponent(credentialId), {
      method: "PATCH",
      body: JSON.stringify({ name: newName }),
    });
  }

  // remove() deletes a passkey. The server wants a passkey assertion from the
  // last few minutes first; when it asks (403 passkey_step_up_required) this
  // runs the step-up prompt once and retries.
  async remove(credentialId) {
    const url = this._path() + "/credentials/" + encodeURIComponent(credentialId);
    try {
      return await this._fetch(url, { method: "DELETE" });
    } catch (err) {
      const code = err && err.response && err.response.data && err.response.data.passkey
        && err.response.data.passkey.code;
      if (err.status !== 403 || code !== "passkey_step_up_required") throw err;
      await this.stepUp();
      return this._fetch(url, { method: "DELETE" });
    }
  }

  static isSupported() {
    return typeof window !== "undefined" && !!window.PublicKeyCredential;
  }
}

// withPasskeys(pb) augments a PocketBase JS SDK instance: every
// pb.collection(name) gains authWithPasskey / registerPasskey / listPasskeys /
// renamePasskey / deletePasskey. authWithPasskey saves into pb.authStore the
// same way authWithPassword does.
export function withPasskeys(pb) {
  if (!pb || typeof pb.collection !== "function") {
    throw new Error("withPasskeys: expected a PocketBase SDK instance");
  }

  const origCollection = pb.collection.bind(pb);
  pb.collection = function (idOrName) {
    const service = origCollection(idOrName);
    const collectionName = idOrName;
    const client = () => new PasskeysClient({
      baseUrl: pb.baseUrl || pb.baseURL || "",
      collection: collectionName,
      authToken: pb.authStore && pb.authStore.token ? pb.authStore.token : null,
      onToken: (token) => {
        if (pb.authStore && pb.authStore.save) pb.authStore.save(token, pb.authStore.record || pb.authStore.model);
      },
    });

    service.authWithPasskey = async function (identity) {
      const result = await client().login(identity);
      if (result && result.token && result.record && pb.authStore && pb.authStore.save) {
        pb.authStore.save(result.token, result.record);
      }
      return result;
    };

    service.authWithPasskeyAutofill = async function (signal) {
      const result = await client().autofillLogin(signal);
      if (result && result.token && result.record && pb.authStore && pb.authStore.save) {
        pb.authStore.save(result.token, result.record);
      }
      return result;
    };

    service.stepUpPasskey   = function ()    { return client().stepUp(); };
    service.registerPasskey = function (name, proof) { return client().register(name, proof); };
    service.listPasskeys    = function ()    { return client().list(); };
    service.renamePasskey   = function (id, n) { return client().rename(id, n); };
    service.deletePasskey   = function (id)  { return client().remove(id); };

    return service;
  };

  return pb;
}

export default { withPasskeys, PasskeysClient, helpers, classifyCeremonyError };
`
