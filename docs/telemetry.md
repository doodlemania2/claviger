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

One finished sign-in counts once, in the request that answers it: password, passkey, OAuth2 provider,
email code, text message code, authenticator code, or the exchange that ends an organization's single
sign-on.

| Event | Counted |
|---|---|
| The account gets its token | `ok` |
| Wrong password, code or passkey; expired code or passkey prompt; no account for the provider identity; account banned or refused by a rule (400, 401, 403, 422) | `error` |
| First factor accepted, second factor still needed | no; the second factor finishes the sign-in |
| The hosted page's finish, consent and code exchange after the sign-in | no; the sign-in is already counted |
| Silent single sign-on, choosing a signed-in account | no; nobody signed in |
| Token refresh, impersonation, passkey step-up, API keys | no |
| Connecting a provider while signed in | no |
| Server fault (5xx), or a request the client gave up on | no |
| Rate limit, account lockout (429) or captcha refusal | no; the attempt was never judged |
| Malformed request, sign-in method that is off | no |
| OAuth2 provider refuses the code or cannot be reached | no; that is a fault or a stale page |
| Cancel at an organization's identity provider | no |

A person who types a wrong password and then the right one is one `error` and one `ok`.
An account that signs in but may not use the client (for example it is not a member of the client's
organization) counts as `ok`: the refusal comes after the sign-in.
Custom routes that call `RecordAuthResponse` themselves are not counted.

## What counts as a code

Email one-time codes (`request-otp`) and text message codes (`request-sms-otp`). `ok` means that the mail
server or the text message provider accepted the message, not that it arrived. A request that sends
nothing (unknown address or number, spent budget, an earlier code used again) is not counted. Recovery
links, verification and reset emails and test emails are not sign-in codes.
