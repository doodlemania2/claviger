# Spec: deleting an account from an app, proved by a provider sign-in, and Apple token revocation

Date: 2026-12-23. Status: built on this branch, security review pending. It extends section 10.6 of `80-88-congregations.md` and `docs/erasure.md`.

## Problem

1. `POST /api/me/erasure` wants a Claviger record token plus a fresh passkey or the password. A person who only ever signed in with Apple or Microsoft has neither, and an app that signs people in through `/oidc` holds only an OIDC access token.
2. Self service always waits for an emailed link, and the grace period is one instance-wide number.
3. Nothing calls Apple's `https://appleid.apple.com/auth/revoke`. Apple expects it when an account is deleted (App Store guideline 5.1.1(v), TN3194).

## Decision in short

A **hosted page**, `/account/delete`, opened by the app in the system browser sheet. Not a bare API: the provider's sign-in needs a browser anyway, the page is the only place that can show the person which account goes, and no app ever handles the proof.

```
app or its server              Claviger                                   provider
  POST /oidc/account-deletion/start   (Bearer: OIDC access token)
      {return_url, state}      ->  a deletion attempt for the token's subject
  <- {url, status_token}
  open url in a browser sheet  ->  GET /account/delete?request=...  (binds this browser)
                                   "Continue with Apple" ------------->  sign in
                                   /api/oauth2-redirect  <------------   code
                                   exchange, compare with the linked identity = PROOF
                                   "Delete my account"   -> the erasure request
  <- return_url?result=...&state=...        (a hint, never the proof)
  POST /oidc/account-deletion/status {status_token}  -> the truth, from the server
```

## The rules

**Start.** The access token is checked as `/oidc/userinfo` checks it: signature, not revoked, not expired, live session, account not banned. It names the subject and the client; nothing in the body can. The client must have at least one `accountDeletionUris` entry, so the feature is off for every client until an operator registers one. `return_url` must equal an entry exactly. An attempt lives 15 minutes, in memory, like the same-window sign-in.

A person with a Claviger record token starts the same page with `POST /api/me/erasure/hosted` (no return address; the page ends with a message).

**The access token is not proof.** It only opens a page. Whoever stole it still has to pass the proof.

**The return addresses are their own list**, not the sign-in redirect URIs. An authorization code is sent to a sign-in redirect URI. Sharing the list would let an authorize request deliver codes to a page that never expected one, and the other way round.

**Proof.** What counts depends on the account:

| Account | Proof |
|---|---|
| Has a usable passkey | The passkey, and only that (the rule of `/api/me/erasure`). It is checked on the page for this deletion only; no session is made |
| No passkey, linked provider | A fresh sign-in with a provider that is already linked |
| No passkey, password sign-in on | The password |

A provider proof is accepted only when all of these hold:

- *Purpose.* The attempt at the provider is made by the server for this deletion. It reuses the same-window store (browser binding cookie, returning-browser ticket, single use) with a purpose field. The ordinary sign-in's finish route refuses an attempt that has a purpose, and the deletion refuses one that has none or another one. So a sign-in can never be used as a proof, nor a proof as a sign-in. The PKCE verifier and the code stay on the server.
- *Person.* The identity (provider, provider id) must be the `_externalAuths` row of the subject. An email match is never enough, nothing is linked, and no account is created.
- *Freshness.* The id_token must carry the nonce of this attempt when there is an id_token. Claviger asks for a real sign-in where the provider documents a way: `prompt=login` (Microsoft, OIDC) and `max_age=0` (OIDC). Asking is not enough, because the person can edit the address and a live session at the provider then answers in silence. So the server also checks `auth_time` in the id_token (`apis/oauth2_fresh_login.go`).
- *Short life.* A proof is good for 5 minutes and one confirmation.

**Strong or not.** A proof is *strong* when Claviger can tell a real sign-in took place: a passkey; Microsoft or OIDC with an `auth_time` in the id_token that is not older than the attempt. Apple counts as strong too, but as a judgement, not as evidence: Apple documents no `prompt` or `max_age` and does not promise an `auth_time`, so Claviger can only know that Apple showed its sheet and the person accepted it. An `auth_time` that is older is refused. Without one (Microsoft sends it only when the optional claim is on) the proof still shows who it is, but not that they signed in just now, so it is not strong and the emailed link is always needed. Google and the plain OAuth2 providers cannot force a sign-in, so they are never strong. The password is not strong. An account with an authenticator app, or in a collection with MFA, is strong only with a passkey.

**The emailed link** can be skipped only for a strong proof **and** only when the operator allowed it for that collection. The grace period can be set for a collection too. Both are settings, `erasure.collections.<name>` = `{graceDays, skipEmail}`; without an entry everything is as before. They are never taken from the request: an app, or someone with its token, must not be able to shorten the wait.

**Refusals.** `last_guardian`, `last_owner` and an open erasure are checked at the start (a 409 for the app), at the confirmation (a message on the page) and again by the job. An unconfirmed emailed request of the same person is replaced by the hosted one. A legal hold does not refuse: as today the job keeps the held rows, and the page and the status never mention a hold. If the account itself is held, the status is `failed` with the code `account_kept`, because the sign-in still exists.

## The result

The page returns `result` = `deleted`, `pending`, `cancelled` or `failed`, plus `state`. **It is a hint.** On a phone another app can claim the same custom scheme, and anyone can type an https address. So the redirect carries no secret, no account id and no code: whoever intercepts it learns only that some deletion ended.

The proof for a server is the **status token**: 40 random characters returned once by the start call, never in a URL, kept by Claviger only as a hash. `POST /oidc/account-deletion/status` answers with the state of that one deletion and nothing else. It keeps working through a grace period and a restart, and as long as the request row exists, when the person's tokens are long dead. Before the confirmation the attempt is only in memory: after a restart its token is unknown (404), and nothing was deleted. No API key is needed. A signed result was rejected: it would be true only at the moment of signing, which is wrong for a grace period.

An app with its own data deletes it **after** the status is `deleted`, from a stored job. Claviger goes first because only its step can still be refused or cancelled. A crash in between leaves a job that asks again; both deletions are idempotent.

## Apple tokens

**Where the token comes from.** The proof itself: exchanging the code gives a refresh token. An account with a passkey is asked, after the passkey, to continue with Apple once more. It can skip that (the person may no longer have that Apple Account).

**Not stored at every sign-in.** Rejected: it would put a long-lived credential of every Apple user at rest, need a KEK that an install may not have, and serve only deletions the person did not start themselves. For these (a superuser, a guardian, a `DELETE` with an API key) there is no token. TN3194 covers it: delete anyway and tell the person how to remove the app in their Apple Account settings. The result email says so, and the result lists Apple as `not_available`. A plain record `DELETE` tells nobody; apps should use the hosted page.

**At rest.** Between page and confirmation: process memory only. From the confirmation to the job: in a hidden field of the request, sealed with AES-256-GCM under a random key that is wrapped by the KEK of `tools/keys`, with the request id as authenticated data. Without a KEK the token is never written: it stays in memory and is lost at a restart (the result then says `failed`). It is removed on cancel, expiry, refusal, failure and success.

**The call.** In the job, after the account is locked and before the links are deleted. One try of at most 10 seconds. A failure never stops the erasure: the result says `pending`, and the 10-minute job tries again with growing pauses, ten tries over about three days, then says `failed` and logs a warning. The log has the HTTP status and Apple's error word, never a token. An account kept by a legal hold keeps its Apple connection.

Only Apple is implemented, behind a small interface. Microsoft and Google have no such requirement.

## Threats

| Threat | Answer |
|---|---|
| Stolen access token | Opens a page; no proof, no deletion. Starts are limited to 20 an hour per account, passwords to 10 |
| Page link sent to a victim (an attacker's own attempt) | The victim's identity is not the one linked to the attacker's account: refused. Nothing is linked |
| Page link of the victim's own attempt, sent to the victim | The attacker needs the victim's token. The victim still sees "Delete your account", signs in, and presses the button |
| Link opened in two browsers | The first visit binds the page to one browser with an HttpOnly cookie |
| Cross-site request | JSON from the same origin only, plus the binding cookie |
| A code or state from another flow | Purpose, PKCE and nonce are the server's; single use |
| Someone at the victim's open browser, still signed in at the provider | `auth_time`, else the emailed link. **Residual:** Apple documents no way to force or prove a new password entry. Apple always shows its own sheet, which on a phone asks for Face ID or the passcode; in a desktop browser it may accept a click. Leave `skipEmail` off if that is not good enough |
| Prompt parameters edited in the URL | `auth_time` is checked on the server |
| Open redirect | Exact match with a registered address, checked again at the end |
| Custom scheme claimed by another app | The redirect is only a hint |
| Status token leaked | Reads one deletion's state |
| Apple down | Retried; never blocks |
| Two clicks, two tabs | The attempt is consumed by the first confirmation; one open erasure per person |

**Private relay addresses.** The emailed link works for them only if the sender's domain is registered with Apple; otherwise the mail bounces quietly and the person can never confirm. That is the main reason to allow `skipEmail`. With a strong proof and `skipEmail`, an account with no usable address can be deleted as well.

## Limits

- Attempts are in process memory: with several replicas the page needs sticky routing, and a restart loses an unconfirmed attempt (nothing was deleted; start again). The confirmed request is in the database.
- A KEK rotated away before a pending revocation is done makes the token unreadable: reported as `failed`.
