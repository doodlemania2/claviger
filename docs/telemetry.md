# Key measures: sign-ins and codes

Two counters answer "can people sign in right now?". They are part of the metrics described in the
[README](../README.md#telemetry): exported over OTLP and in the Prometheus text of `GET /api/metrics`,
and absent (at no cost) while neither is configured.

| Metric (Prometheus name) | Type | Attributes | Meaning |
|---|---|---|---|
| `claviger.signins` (`claviger_signins_total`) | counter | `result` = `ok` / `error`, `app` | sign-ins finished |
| `claviger.codes.sent` (`claviger_codes_sent_total`) | counter | `result` = `ok` / `error` | one-time sign-in codes sent by email or text message |

Both are cumulative from process start, and every combination of attributes exists at 0 from the start,
so "no failures" can be told apart from "not reported". No address, id or text sent by a client is ever
an attribute.

## The app list

`app` is a slug from a list that the deployment sets. Without the list every sign-in is `other`.

```
CLAVIGER_SIGNIN_APPS=client:<client id>=web,client:<client id>=web,collection:members=portal
```

- `client:<OAuth client id>` is for sign-ins on the hosted OpenID Connect and device pages.
- `collection:<auth collection name or id>` is for sign-ins straight to the API and on Claviger's own
  pages, which go to no OAuth client.
- Several keys may share a slug. A slug is 1 to 32 lower case letters, digits or dashes.
- An OAuth client that is not listed is `other`, even when its collection is listed.
- At most 64 entries. An invalid, repeated or surplus entry is left out with a line on stderr that names
  its position. The rest still counts, and the server starts either way.

The list is read at start; a change needs a restart.

## What counts as a sign-in

`ok / (ok + error)` is the share of sign-ins that Claviger did not break. It falls when sign-in is broken, and
not when people mistype. An attempt counts once, in the request that ends it. The methods are password, passkey,
OAuth2 provider, email code, text message code, authenticator code and an organization's single sign-on.

| Event | Counted |
|---|---|
| The account gets its token (on a hosted page: the page's finish step accepts it) | `ok` |
| Server fault in any step that belongs to an attempt, also when the answer hides it behind a generic refusal | `error` |
| A provider that cannot be reached, refuses our credentials or our redirect address, or sends an unusable answer | `error` |
| A provider that sends the person back with an error (`server_error`, `temporarily_unavailable`, ...) or without a code | `error` |
| Accepted credentials that the hosted page's finish step then refuses with 401 or 403 (lost cookie or session) | `error` |
| A provider sign-in that comes back to a browser without the cookies of its start | `error` |
| **A correct refusal**: wrong password, code or passkey; expired code; unknown, banned or not admitted account; not a member of the client's organization | no, see below |
| Cancel at the provider (`access_denied`, `user_cancelled...`) | no |
| A stale, replayed or made-up page: unknown or used state, provider code or exchange code; a finish for a request that is over | no |
| First factor accepted, second factor still needed | no; the second factor finishes the sign-in |
| Silent single sign-on, choosing a signed-in account, token refresh, impersonation, passkey step-up, API keys | no; nobody signed in |
| Connecting a provider while signed in | no |
| A request the client gave up on, rate limit or lockout (429), captcha refusal, malformed request, sign-in method that is off | no |

**Hosted pages.** Accepted credentials are counted by the page's finish step (`/oidc/login/finish`,
`/oidc/device/finish`), not before, so one attempt is never both `ok` and `error`. A finish that is sent twice
counts once. A page closed before its finish counts nothing.

A hook that refuses a sign-in should return an API error such as `ForbiddenError`. A plain error is answered
with 400 as well, but counts as `error`, because nobody decided to refuse. Custom routes that call
`RecordAuthResponse` themselves are not counted.

### Where the refusals are

`claviger.auth.attempts` (`claviger_auth_attempts_total`) counts attempts by `auth.method` (`password`, `oauth2`,
`otp`, `webauthn`, `apikey`) and `auth.outcome` (`success`, `failure`). Wrong passwords and unknown accounts are
its `password` failures. It is not complete:

- `otp`, `webauthn` and `oauth2` count only once the code, the passkey or the provider's code was accepted.
  A wrong or expired email code, a failed passkey and a refused provider code are missing.
- Text message codes, authenticator and backup codes, and organization single sign-on are missing altogether.
- A first factor that still needs a second one is a `failure`.
- Lockouts (429) are missing.

For those, use `claviger.http.server.requests` by route and status code.

### What still reads 100%

Alert on missing traffic and on HTTP errors as well, because these faults leave the share at 100%:

- a page or a script that does not load, so that nobody gets to try;
- a code that the mail server or the text message provider accepted and never delivered;
- a rate limit or lockout that answers 429 to everyone;
- a captcha that refuses everyone, for example with `failClosed` while its provider is down;
- anything after the finish step: consent, `/oidc/authorize/callback`, the client's call to `/oidc/oauth/token`;
- correct credentials that are wrongly refused with a 4xx, for example by an auth rule that matches nobody.

### What the code cannot tell apart

- `invalid_grant` from an OAuth2 provider means a stale code, or a redirect address that does not match. It is an
  `error` only when the description names the redirect or reply address, and nothing about an expired or used
  code. Without a description, or with one that lists every cause, it is not counted.
- A provider that reports a stale code in its own way, not as `invalid_grant` or `bad_verification_code`, gives
  an `error`. So does an organization provider's refusal of a code (`token_failed`), whatever its reason.
- A failed SAML response is an `error`, although it can be a Cancel, which has no code of its own there.
- An OAuth2 pop-up that comes back with an error names no collection, so it is `other`.
- When the database cannot even say which client a hosted page is for, the error goes to the collection's app
  or to `other`.
- A failing passkey autofill prompt is not counted: the page starts it by itself.

## What counts as a code

Email one-time codes (`request-otp`) and text message codes (`request-sms-otp`). `ok` means that the mail
server or the text message provider accepted the message, not that it arrived. `error` means that it refused
the message or could not be reached, or that our own fault stopped the code before the send (the database is
down, text messages are on but no provider is set up). A request that sends nothing on purpose (unknown
address or number, spent budget, an earlier code used again) or that is malformed is not counted. Recovery
links, verification and reset emails and test emails are not sign-in codes.

## How far to trust the numbers

The sign-in endpoints are public. Wrong passwords change nothing, but **an outsider can still inflate both
counters**: with sign-ins to an account of their own, by finishing a hosted page without its cookie, or with a
provider sign-in that names a wrong redirect address. Rate limits slow that down and do not prevent it. Use the
numbers for a dashboard or an alert, not for billing or for a security decision.

The hosted pages send the reference of their request in the `X-Claviger-Sign-In` header. The server looks it
up and maps the client it finds to the list above. The value itself never becomes a label, a made-up one is
ignored, and nothing but these counters reads it. Someone who holds a live reference can file their own
attempts under that client, or keep their own `ok` from being counted. They cannot create a new `app` value.
