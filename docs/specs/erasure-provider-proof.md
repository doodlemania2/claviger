# Spec: deleting an account from an app, proved by a provider sign-in, and Apple token revocation

Date: 2026-12-23. Status: built on this branch, first security review worked in, second one pending. It extends section 10.6 of `80-88-congregations.md` and `docs/erasure.md`.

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
| Has had a usable passkey for 30 days, or since it was created | The passkey, and only that (the rule of `/api/me/erasure`). It is checked on the page for this deletion only; no session is made |
| Has only newer passkeys | The passkey, or what the account had before it (the next rows) |
| No passkey, linked provider | A fresh sign-in with a provider that is already linked |
| No passkey, password sign-in on | The password |

A provider proof is accepted only when all of these hold:

- *Purpose.* The attempt at the provider is made by the server for this deletion. It reuses the same-window store (browser binding cookie, returning-browser ticket, single use) with a purpose field. The ordinary sign-in's finish route refuses an attempt that has a purpose, and the deletion refuses one that has none or another one. So a sign-in can never be used as a proof, nor a proof as a sign-in. The PKCE verifier and the code stay on the server.
- *Person.* The identity (provider, provider id) must be the `_externalAuths` row of the subject. An email match is never enough, nothing is linked, and no account is created.
- *Freshness.* The id_token must carry the nonce of this attempt when there is an id_token. Claviger asks for a real sign-in where the provider documents a way: `prompt=login` (Microsoft, OIDC) and `max_age=0` (OIDC). Asking is not enough, because the person can edit the address and a live session at the provider then answers in silence. So the server also checks `auth_time` in the id_token (`apis/oauth2_fresh_login.go`).
- *Short life.* A proof is good for 5 minutes and one confirmation.

**What a proof is worth.** Three levels (`core.ErasureAssurance`):

| Level | When |
|---|---|
| `strong` | The person's own sign-in, made moments ago: a passkey, or a provider whose id_token has the nonce and an `auth_time` that is not older than the attempt |
| `known` | The person's own sign-in, but nothing shows that they signed in just now: an id_token without a fresh `auth_time`, Google, plain OAuth2 providers, the password. Also every provider sign-in of an account with an authenticator app or in a collection with MFA |
| `recent` | A provider that was connected to the account in the last 30 days, or a passkey added in that time |

*No provider is believed without an `auth_time`.* That includes Apple. Apple documents no `prompt` or `max_age`, and does not document `auth_time` either, so most Apple sign-ins are `known`. Microsoft sends `auth_time` only when the optional claim is on. An old `auth_time` after `prompt=login` is refused (`stale_login`); with Apple, which cannot be asked, it only does not count.

*Why the age of a link matters.* Connecting a provider to an account takes only a session. Whoever holds a stolen record token can connect their own Apple Account, and then prove the deletion with it: person, nonce and `auth_time` all check out. So a link younger than 30 days is `recent`. A link made with the account itself (within a minute of the account's own `created`, and only when that is an autodate field) is the original one, whatever its age: a new account can delete itself at once. Limit: an account without a verified address gets its link made anew at its second sign-in, and then counts as `recent` for 30 days.

*Why a new passkey is `recent` too.* The first passkey takes only a sign-in of the last few minutes. Someone who just connected their own Apple Account has that, so a new passkey that counted for more would be a way around the rule above. And for 30 days it does not shut out the provider or password the account had before: otherwise a person whose mail bounces could add a passkey and then be unable to delete the account. It loses nothing, because those sign-ins were enough the day before.

**What follows** (`core.HostedErasurePlan`). The settings are per collection, `erasure.collections.<name>` = `{graceDays, skipEmail, waitDays}`, and off by default. They are never taken from the request: an app, or someone with its token, must not be able to shorten the wait.

| Level | Default | With settings |
|---|---|---|
| `strong` | Emailed link, then `graceDays` | `skipEmail`: no link, `graceDays` (0 = at once). Else as `known` |
| `known` | Emailed link, then `graceDays` | `waitDays` (1 to 30): no link. The account is locked for that many days, the email is a notice, the person can cancel |
| `recent` | Emailed link, then at least the instance's grace period and at least a day | The same. No setting changes it |

"No strong proof, no emailed link, no waiting" cannot be expressed: `waitDays` 0 means the emailed link is needed.

**Why a waiting period may replace the link.** Many people who only use Apple can never give a strong proof, and mail to a Hide My Email address can bounce in silence. If the link were the only way, they could not delete their account at all. The waiting period stops the same attacks in another way: the owner is told by email, sees it at the next sign-in, and can undo it.

**Changing one's mind.** During the wait the account is locked. A passkey sign-in cancels, as before. A sign-in with a provider or the password does not cancel by itself: the hosted sign-in page says that the account is due for deletion and when, and asks. The refusal carries a token of 10 minutes, signed with the account's own key, that can only cancel that one deletion (`apis/erasure_pending.go`). The link in the email works too.

**Refusals.** `last_guardian`, `last_owner` and an open erasure are checked at the start (a 409 for the app), at the confirmation (a message on the page) and again by the job. An unconfirmed emailed request of the same person is replaced by the hosted one. A legal hold does not refuse: as today the job keeps the held rows, and the page and the status never mention a hold. If the account itself is held, the status is `failed` with the code `account_kept`, because the sign-in still exists.

## The result

The page returns `result` = `deleted`, `pending`, `cancelled` or `failed`, plus `state`. **It is a hint.** On a phone another app can claim the same custom scheme, and anyone can type an https address. So the redirect carries no secret, no account id and no code: whoever intercepts it learns only that some deletion ended.

The proof for a server is the **status token**: 40 random characters returned once by the start call, never in a URL, kept by Claviger only as a hash. `POST /oidc/account-deletion/status` answers with the state of that one deletion and nothing else. It keeps working through a grace period and a restart, and as long as the request row exists, when the person's tokens are long dead. Before the confirmation the attempt is only in memory: after a restart its token is unknown (404), and nothing was deleted. No API key is needed. A signed result was rejected: it would be true only at the moment of signing, which is wrong for a grace period.

An app with its own data deletes it **after** the status is `deleted`, from a stored job. Claviger goes first because only its step can still be refused or cancelled. A crash in between leaves a job that asks again; both deletions are idempotent.

## Apple tokens

**Where the token comes from.** The proof itself: exchanging the code gives a refresh token. An account with a passkey is asked, after the passkey, to continue with Apple once more. It can skip that (the person may no longer have that Apple Account).

**Not stored at every sign-in.** Rejected: it would put a long-lived credential of every Apple user at rest, need a KEK that an install may not have, and serve only deletions the person did not start themselves. For these (a superuser, a guardian, a `DELETE` with an API key) there is no token. TN3194 covers it: delete anyway and tell the person how to remove the app in their Apple Account settings. The result email says so, and the result lists Apple as `not_available`. A plain record `DELETE` tells nobody; apps should use the hosted page.

**At rest.** Between page and confirmation: process memory only. From the confirmation to the job: in a hidden field of the request, sealed with AES-256-GCM under a random key that is wrapped by the KEK of `tools/keys`, with the request id as authenticated data. Without a KEK, or when the key service does not answer, the token is never written: it stays in memory and is lost at a restart (the result then says `failed`). The key is wrapped before the transaction, and a later try reuses the sealed token, so a key service that is down never stops an erasure. It is removed on cancel, expiry, refusal, failure and success.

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
| Stolen record token, thief connects their own provider account | The link is `recent`: emailed link to the owner's address, then the grace period |
| Someone at the victim's open browser, still signed in at the provider | No fresh `auth_time`, so not strong: emailed link, or the waiting period with a notice. **Residual with `waitDays`:** an owner who reads no mail and does not sign in for that many days loses the account |
| Someone keeps a deletion from happening | They must sign in as the person first. It is audited (`via: sign_in`), and the person can start again |
| Page opened first by someone else | They see a masked address until the proof |
| One person fills the store of attempts | Attempts that are over make room for new ones |
| Prompt parameters edited in the URL | `auth_time` is checked on the server |
| Open redirect | Exact match with a registered address, checked again at the end |
| Custom scheme claimed by another app | The redirect is only a hint |
| Status token leaked | Reads one deletion's state |
| Apple down | Retried; never blocks |
| Two clicks, two tabs | The attempt is consumed by the first confirmation; one open erasure per person |

**Private relay addresses.** The emailed link works for them only if the sender's domain is registered with Apple; otherwise the mail bounces quietly and the person can never confirm. That is the reason for `waitDays`. With it, or with a strong proof and `skipEmail`, an account with no usable address can be deleted as well.

## When something breaks

- The request, the lock and the audit entries are one transaction. If any of them fails, the page says so and nothing is left to run later.
- If the job gives up after the account was erased, the status is `deleted`, because for the person it is. The request stays `failed`, `result.errors` names the steps that are left, and an error is logged for the operator. A pending revocation is still tried again.

## Limits

- Attempts are in process memory: with several replicas the page **and the status call** need sticky routing until the person confirms (another replica answers 404), and a restart loses an unconfirmed attempt (nothing was deleted; start again). The confirmed request is in the database.
- A KEK rotated away before a pending revocation is done makes the token unreadable: reported as `failed`.
