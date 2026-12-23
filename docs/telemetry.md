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

`ok / (ok + error)` is the share of sign-ins that work, so it falls when people mistype and when sign-in
is broken. An attempt counts once, in the request that ends it. The methods are password, passkey, OAuth2
provider, email code, text message code, authenticator code and an organization's single sign-on.

| Event | Counted |
|---|---|
| The account gets its token (on a hosted page: the page's finish step accepts it) | `ok` |
| Wrong password, code or passkey; expired code; no account for the provider identity; account banned or refused by a rule | `error` |
| Server fault (5xx) in any step that belongs to an attempt, the hosted page's finish step included | `error` |
| A provider that cannot be reached, refuses our credentials or sends an unusable answer | `error` |
| A provider that sends the person back with an error (`server_error`, `temporarily_unavailable`, ...) or without a code | `error` |
| Cancel at the provider (`access_denied`, `user_cancelled...`) | no |
| A stale or replayed page: used or expired state, provider code or exchange code; a finish for a request that is over | no |
| First factor accepted, second factor still needed | no; the second factor finishes the sign-in |
| Silent single sign-on, choosing a signed-in account, token refresh, impersonation, passkey step-up, API keys | no; nobody signed in |
| Connecting a provider while signed in | no |
| A request the client gave up on, rate limit or lockout (429), captcha refusal, malformed request, sign-in method that is off | no |

A person who types a wrong password and then the right one is one `error` and one `ok`.

**Hosted pages.** A refusal counts where it happens. Accepted credentials are not counted there but by the
page's finish step (`/oidc/login/finish`, `/oidc/device/finish`): `ok`, or `error` when that step fails with
our own 5xx. So one attempt is never both. A page closed before its finish counts nothing. An account that is
not a member of the client's organization counts as `ok`: it signed in, and the refusal is about the client.
Everything after the finish (consent, `/oidc/authorize/callback`, the client's call to `/oidc/oauth/token`)
is not counted, faults included, because the attempt is already an `ok`. Watch the HTTP error metrics of
those routes for that.

**What the code cannot tell apart:**

- A passkey prompt that expired gets the same answer as an account without a passkey: `error`.
- An identity provider's refusal of a single sign-on code (`token_failed`) is always an `error`, and so is a
  failed SAML response, where Cancel has no code of its own.
- `invalid_grant` from an OAuth2 provider is taken as a stale code and not counted, although a wrong redirect
  address can cause it too.
- An OAuth2 pop-up that comes back with an error names no collection, so it is `other`. With several replicas
  it counts even when nobody waits for it any more.
- When the database cannot even say which client a hosted page is for, the error goes to the collection's app
  or to `other`. A page that does not load at all is no attempt: alert on missing traffic and on 5xx as well.
- A failing passkey autofill prompt is not counted: the page starts it by itself.

Custom routes that call `RecordAuthResponse` themselves are not counted.

## What counts as a code

Email one-time codes (`request-otp`) and text message codes (`request-sms-otp`). `ok` means that the mail
server or the text message provider accepted the message, not that it arrived. `error` means that it refused
the message or could not be reached, or that our own fault stopped the code before the send (the database is
down, text messages are on but no provider is set up). A request that sends nothing on purpose (unknown
address or number, spent budget, an earlier code used again) or that is malformed is not counted. Recovery
links, verification and reset emails and test emails are not sign-in codes.

## How far to trust the numbers

The sign-in endpoints are public, so **an outsider can inflate both counters**, for example with wrong
passwords. Rate limits slow that down and do not prevent it. Use the numbers for a dashboard or an alert, not
for billing or for a security decision.

The hosted pages send the reference of their request in the `X-Claviger-Sign-In` header. The server looks it
up and maps the client it finds to the list above. The value itself never becomes a label, a made-up one is
ignored, and nothing but these counters reads it. Someone who holds a live reference can file their own
attempts under that client, or keep their own `ok` from being counted. They cannot create a new `app` value.
