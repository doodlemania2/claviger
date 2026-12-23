# Claviger as an OpenID Connect provider

Claviger can sign users in to other applications (Grafana, oauth2-proxy, Outline, your own apps) with
OpenID Connect. Users sign in on a Claviger-hosted page with the same methods they use everywhere else:
password, passkey, a code by text message where the collection allows it, and an authenticator-app code where the account has one.

It is built on [zitadel/oidc](https://github.com/zitadel/oidc) (`pkg/op`), with Claviger-owned storage,
sign-in pages and key management. Design notes: `docs/spikes/71-oidc-provider.md`.

**Nothing changes until you register a client.** The routes exist, but `/oidc/authorize` rejects unknown
clients, and there is no background work: no cron, no key generation, no writes on idle traffic.

## Requirements

- **The settings encryption key.** Signing keys are stored in `_signingKeys`, encrypted with it
  (`PB_ENCRYPTION_KEY`, 32 characters, passed as `--encryptionEnv`; see the README). Without it the
  provider **does not start** outside dev mode: no `/oidc` routes, one log line
  ("OpenID Connect provider is disabled: ..."), and key creation is refused. In dev mode (`--dev`) keys may be
  stored unencrypted, with a warning. Losing or changing the key makes the stored signing keys unreadable;
  create new ones with `claviger oidc rotate-keys`.
- **The application URL** (Settings, Application) must be the public `https://` URL. The issuer is
  `<application URL>/oidc`. `http://` is accepted only for localhost and in dev mode.

## Register a client

Admin UI: **OpenID Connect**, **New client**. Or the API (superuser token):

```sh
curl -X POST https://auth.example.com/api/oidc/clients \
  -H "Authorization: $SUPERUSER_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "Grafana",
    "authCollection": "users",
    "redirectUris": ["https://grafana.example.com/login/generic_oauth"],
    "postLogoutUris": ["https://grafana.example.com/login"],
    "firstParty": true
  }'
```

The response carries `clientId` and, for confidential clients, `clientSecret`. **The secret is shown once**;
only a hash is stored. `POST /api/oidc/clients/{id}/secret` replaces it.

| Field | Meaning |
| --- | --- |
| `authCollection` | The one auth collection whose users can sign in to this client (not `_superusers`). |
| `public` | No secret (single-page and native apps). PKCE is always required for public clients. |
| `redirectUris` | **Exact match**, no wildcards. `https` only; `http` only for `localhost`/`127.0.0.1`. Native apps may use a loopback URI (any port, RFC 8252) or a reverse-domain scheme. |
| `postLogoutUris` | Allowed `post_logout_redirect_uri` values for RP-initiated logout. |
| `accountDeletionUris` | Where the [account deletion page](#account-deletion) may send the browser back to. Same rules as `redirectUris`, but its own list. Empty (default): the client cannot start a deletion. Set it with the API or on the `_oauthClients` record. |
| `scopes` | Allowed scopes. Empty means `openid profile email offline_access`. Add `phone` for the phone number claims ([sms-sign-in.md](sms-sign-in.md)). |
| `firstParty` | Skips the consent screen. Leave it off for anything you do not run yourself. |
| `requirePkce` | Defaults to on; confidential clients are asked for PKCE too (OAuth 2.1). |
| `accessTokenType` | `jwt` (default, 5 minutes) or `opaque` (use introspection). |
| `signingAlg` | `RS256` (default) or `ES256`: the algorithm of the ID and access tokens issued to the client. |
| `allowDeviceFlow` | Off by default. Lets the client use the [device authorization grant](#device-authorization-grant) (RFC 8628). |
| `idTokenSeconds` | Lifetime of the ID token, 60 to 3600 seconds (empty or 0: 3600). For a relying party that sends the ID token as its API bearer token. A refresh returns a new ID token each time, so a short value costs the client one refresh per period. |
| `refreshGraceSeconds` | How long after a refresh the client may present the rotated refresh token again, because the response was lost on the way (1 to 120 seconds; empty or 0: 10). Only the same client, and only while the new pair is unused. Widen it only for a client on a slow path whose retry lands after 10 seconds: within the window, a copied rotated token can be redeemed once, and the real client is then signed out instead of the reuse being detected. |
| `requireFreshSignIn` | Off by default. Every sign-in to this client is a new one, as if each request had `prompt=login`, whatever the request says: an account that is already signed in to the browser is never used, `prompt=none` answers `login_required`, and [providers](#a-new-sign-in-at-a-provider) are asked for a new sign-in too. For apps on shared devices. |
| `disabled` | Refuses the client everywhere without deleting it. |

Clients are the `_oauthClients` system collection (superusers only). Changes are audited; the secret hash is
redacted from the audit log and never returned by the records API.

## Client templates for church software

**New client** can start from a template (Church Online Platform, MinistryPlatform, Blackbaud ID, or a generic
application). Pick one, fill in the placeholders (your product's tenant URL), read the list of claims that
will be sent to that third party, tick the confirmation, and **Apply template**: the form is filled in and you
review it before creating the client. Templates are JSON files embedded in the binary
(`oidc/templates/*.json`); `GET /api/oidc/client-templates` (superuser only) returns them. Setup guides and
the vendor survey are in [docs/sso](sso/README.md). **None of the guides has been verified end to end yet.**

## Sign in with an OAuth2 provider

When the client's auth collection has OAuth2 enabled, the hosted sign-in page shows one "Continue with
<provider>" button per configured provider (Microsoft, Google, a generic OpenID Connect provider, and the
rest), next to the password form and the passkey button. The button takes the same window to the provider
and back (no pop-up), then exchanges the result for the same Claviger token as the other methods, so second
factors, bans, org membership and consent behave exactly as for a password sign-in. Working in one window is
what lets a native app sign in through the system's auth session (iOS `ASWebAuthenticationSession`, Android
Custom Tabs), which has no second window.

Set it up on the auth collection (Collections, Options, OAuth2) and register
`<application URL>/api/oauth2-redirect` as the redirect URI at the provider. Nothing is shown when OAuth2 is
off or no provider is configured.

How the round trip is protected: before leaving, the page registers the attempt with
`POST /api/oauth2-same-window/start` (JSON only: collection, provider, PKCE verifier, the hosted page to come
back to, which must be `/oidc/login` or `/oidc/device/verify`, and, when connecting a provider, the account's
token, which must be a live sign-in of that collection). The server keeps it in memory under a random state
starting with `clvsw_` (at most 20 live attempts per IP; a 21st replaces that IP's oldest unanswered one if it
is at least a minute old, and is refused otherwise; behind a proxy, set the trusted proxy headers so that each
person has their own IP here),
and ties it to the browser with an HttpOnly, SameSite=Lax cookie per attempt (`__Host-claviger_oauth2b_<id>`
over https; only its hash is kept). Start and finish take same-origin JSON requests only. `/api/oauth2-redirect`
records the provider's answer for that state once (GET, or Apple's `form_post`), gives the browser that came
back a one-time ticket as a second HttpOnly cookie (`__Host-claviger_oauth2t_<id>`, two minutes), and sends it
back with only `#oauth2=<state>`. If a browser ever arrives at finish with the binding but without the ticket
cookie, the server logs a WARN with `reason=ticket_cookie_missing`. The page then redeems the answer once with `POST /api/oauth2-same-window/finish`,
which needs both cookies and deletes the attempt whatever happens. So the answer only counts in the browser that
both started the attempt and came back from the provider: someone who starts an attempt and gets another person
to sign in with its state never sees the ticket, which stays a cookie in that person's browser and is never in a
URL (so no redirect can carry it on). The code is never in the URL of a page either (a provider that answers
with a query string puts it in the `/api/oauth2-redirect` request, as upstream does). An expired or repeated
answer goes back to the page, which says the sign-in did not complete; an unknown one gets a short page that says
to start again. Any other state (the JS SDK's realtime pop-up flow) is handled as before. Start, the provider's
answer and finish must reach the same server process: with several replicas (`CLAVIGER_MULTI_REPLICA`) that
needs sticky routing, otherwise the person is asked to start again.


A provider identity that matches no account, in a collection that does not create accounts, can be connected after a password sign-in. The page also has "Forgot your password?". See [account-pages.md](account-pages.md).

## Create account on the hosted page

When a guest can create accounts in the client's auth collection, the sign-in page shows a "Create account"
link under the password form (#155). It asks for an email address and a password (typed twice), and a name when
the collection has a `name` field. Nothing is shown otherwise.

- **When it shows.** The collection's `createRule` decides, the way the records API does: `null` (superusers only)
  shows no link, `""` shows it, and a rule is run once as a guest against an empty new record, so a rule such as
  `@request.auth.id = ""` shows it and `@request.auth.id != ""` does not. A rule that depends on a value the person
  has yet to type (`@request.body.inviteCode = "x"`) cannot be decided before the form is filled in, and counts as
  "no". Invite-only collections therefore do not advertise sign-up.
- **How the account is made.** There is no sign-up endpoint of Claviger's own. The page calls
  `POST /api/collections/<collection>/records`, so the create rule, field validation (the collection's password
  length and the rest), record hooks, the `<collection>:create` rate limit rule and the **sign-up captcha** all apply
  exactly as for any other caller. With the captcha's sign-up action on, the page loads the provider widget and its
  domains are added to the page policy; the policy otherwise stays `script-src 'self'` with no inline script.
- **After creation.** The page signs in with the new password (a login captcha is asked for again if that action is on),
  then finishes the same authorize request through `/oidc/login/finish`, so second factors, bans, organization
  membership and consent behave as for any password sign-in. If that sign-in cannot complete (for example the collection
  wants a verified address first), the page returns to the sign-in form with the address filled in.
- **Verification email.** When SMTP is enabled the page then calls `request-verification`, as the JS SDK does. The ID
  token has no `email_verified` claim (false) until the address is confirmed.
- **What the page says about an address.** Whatever the server refuses (an address that already has an account, an
  address-domain rule), the page shows one text: "We could not create an account with those details. If you already
  have an account, go back and sign in." Only a malformed address and a rejected password get their own message.
  The records API itself still names the field that failed, as it does for every client of that collection, so this
  keeps a person from learning it by accident on this page; it is not a defence against someone who calls the
  records API directly (use the create rule, the captcha and the rate limit for that).

## Endpoints

All under the issuer `https://<host>/oidc`:

| Endpoint | Path |
| --- | --- |
| Discovery | `/oidc/.well-known/openid-configuration` (also `/.well-known/openid-configuration`, which redirects) |
| JWKS | `/oidc/keys` |
| Authorization | `/oidc/authorize` (code flow, PKCE `S256`) |
| Token | `/oidc/oauth/token` (`authorization_code`, `refresh_token`, and `urn:ietf:params:oauth:grant-type:device_code` for clients with `allowDeviceFlow`) |
| Device authorization | `/oidc/device_authorization` (RFC 8628) |
| UserInfo | `/oidc/userinfo` |
| Introspection | `/oidc/oauth/introspect` (RFC 7662; confidential clients; a client sees only tokens issued to itself, anything else answers `{"active":false}`, and an active answer carries `aud` = the client id) |
| Revocation | `/oidc/revoke` (RFC 7009) |
| End session | `/oidc/end_session` (RP-initiated logout) |
| Sign-in, consent, account chooser | `/oidc/login`, `/oidc/consent` (hosted pages; the chooser is the sign-in page when there is a choice to make) |
| Account deletion | `/oidc/account-deletion/start`, `/oidc/account-deletion/status` ([below](#account-deletion)) |
| Device verification | `/oidc/device` (hosted page where a person enters the code) |

Cross-origin (CORS) access to these endpoints is open to any origin but never credentialed: no
`Access-Control-Allow-Credentials`, and the origin is not reflected. Browser clients call the token and userinfo
endpoints with form posts and bearer tokens; the sign-in cookies are never readable cross-origin.

Client authentication at the token endpoint: `client_secret_basic` and `client_secret_post` for confidential
clients, `none` for public ones. The implicit and hybrid flows are **not offered** (discovery says so, and a
client asking for `id_token` or `code id_token` is refused). The `password` and `client_credentials` grants are
not offered either. The device grant is advertised in discovery (`device_authorization_endpoint` and the grant
type) whenever the provider runs, because discovery is global; a client without `allowDeviceFlow` is refused at the
device endpoint with `unauthorized_client`.

Management API for the admin UI (superuser only): `GET /api/oidc/status`, `POST /api/oidc/clients`,
`POST /api/oidc/clients/{id}/secret`, `GET /api/oidc/keys`, `POST /api/oidc/keys/rotate`.

## How sign-in works

1. The application sends the browser to `/oidc/authorize` (with PKCE). Claviger validates it and redirects to
   `/oidc/login?authRequestID=...`.
2. The hosted page signs the user in against the client's auth collection through the ordinary endpoints
   (`auth-with-password`, passkey login, `auth-with-totp` for the second factor). If this browser already has a
   [single sign-on session](#single-sign-on-and-the-account-chooser) the page skips the credentials, or offers the account chooser (see below).
3. The page sends the resulting Claviger token to `POST /oidc/login/finish`. Claviger accepts it only when it is
   a **fresh sign-in with a session** (not an API key, not a token that predates sessions, not older than
   15 minutes) of the client's collection, and the account is not banned.
4. Non-first-party clients get a consent screen; the grant is remembered per user, client and scopes, and
   audited. Declining redirects to the client with `error=access_denied`.
5. The browser resumes at `/oidc/authorize/callback`, which issues the code and redirects to the client.

The authorize request id is a bearer value, so the first load of the sign-in page binds the request to that
browser with a per-request `HttpOnly` cookie. Finish, consent and callback refuse any other browser.

The hosted pages use external scripts and styles only; the CSP is `default-src 'none'; script-src 'self'; ...`
with no `unsafe-inline`.

**CAPTCHA.** When Settings, CAPTCHA requires a token for password sign-in (`login`) or passkey sign-in
(`passkey_login`), the sign-in page reads the widget settings from the collection's `auth-methods` response,
renders the provider widget, and sends the token in `X-Captcha-Token` with `auth-with-password` and passkey
`login-begin`, the same way `/passkeys` does. The provider script is loaded only in that case, and the page's
CSP then gains the provider's domains (script, frame, XHR and, for hCaptcha, style) and nothing else: the same
narrow table `/passkeys` and the admin UI use, with still no `unsafe-inline`. A deployment without a CAPTCHA
gets exactly the strict policy above. Other pages (consent, errors) never get the extension. A provider outage
follows `failClosed` as everywhere else (open by default, so a church is not locked out of sign-in).

## Single sign-on and the account chooser

After a sign-in on `/oidc/login` the browser gets one cookie, `claviger_oidc_sso`: `HttpOnly`, `SameSite=Lax`,
`Secure` on https, `Path=/oidc`, valid 12 hours. A browser can be signed in to **several accounts at once** (a
person's work and personal account, a shared family device, a member account and an admin account), up to
**5**. Each account has its own server-side session: 32 random bytes and **nothing else** (no token, no id, no
claim), of which the server stores only the SHA-256 in `_oauthSso`, next to the id of the Claviger session (`sid`)
the sign-in created. The cookie holds the (up to five) values joined with `~`, which is not a base64url
character. A later `/oidc/authorize` from the same browser is completed by the sign-in page without asking for
credentials: it re-checks that the Claviger session behind the chosen account is alive and the account is not
banned, then issues the code with the original `auth_time`, `acr`, `amr` and the same `sid` (so revoking that
session ends every client's refresh chain at once).

A code is good for its session only: once the sign-in behind it has ended (logout, revocation, a ban), the token
endpoint refuses the code, and a logout also voids the session's authorize requests that wait for consent and its
approved devices that have not collected their tokens.

Which account carries a request:

- **One account can** (the others belong to another auth collection, are not members of the client's
  organization, or are too old for `max_age`): it is used silently, as before. A browser with only one account
  behaves exactly like the old single session.
- **More than one can, and there is no `login_hint`**: the sign-in page is the **account chooser**: one button per
  account (initial, name, email, collection), "Use another account", a "Sign out" link per account and "Sign out of
  all accounts". Accounts that cannot be used for this client are listed greyed out with the reason.
- **`login_hint`** (an email, a username or a record id) picks the matching signed-in account without a page. With
  `prompt=select_account` the chooser opens with that account highlighted. A hint that names nobody signed in sends
  the user to the sign-in page, with the identity prefilled.
- **`prompt=select_account`** always shows the chooser when the browser has any account (the sign-in page when it
  has none).
- **`prompt=none`** succeeds silently when exactly one account can carry the request (or `login_hint` names one).
  With several and no resolving hint the client receives `account_selection_required`; with none,
  `login_required`; if consent is missing, `consent_required`. All are redirects, with no page, and say nothing
  about the accounts.
- **Consent** is still asked for any client that is not first party, once per user, client and scopes.
- **`prompt=login`**, "Use another account" and a **`max_age`** older than a sign-in (`max_age=0` always) ask for
  credentials. A sign-in replaces the browser's session for **that account** only (new cookie value, old row
  deleted) and adds to the others; a sixth account pushes out the oldest one from the browser (its Claviger session
  stays alive for the relying parties that hold it).
  This reaches the "Continue with ..." buttons too: see [below](#a-new-sign-in-at-a-provider).
- **`prompt=consent`** shows the consent page again for a client that is not first party.

An account leaves the chooser when its Claviger session is revoked or expires (the user, an administrator, a
password change, a ban), when it is banned or deleted (re-checked on every use, so this is immediate), after 12
hours, when the chooser signs it out, and on `end_session`:

- with an `id_token_hint`, only the account named by the hint signs out: the Claviger session of its `sid` and every
  OIDC token issued under it are revoked, and so is a newer sign-in of the same account in this browser (see
  [Logout](#logout)); the browser's other accounts stay, and the cookie is rewritten without it;
- without a hint, nothing says who is leaving, so Claviger shows a confirmation form first, and only the person's
  confirmation signs every account of the browser out and clears the cookie (a hostile page can no longer sign a
  user out of all accounts by itself);
- the chooser's "Sign out" and "Sign out of all accounts" do the same for one or all accounts, and need the
  request's browser binding.

### A new sign-in at a provider

A provider with a session of its own answers "Continue with ..." without asking anybody. So when the request has
`prompt=login` or a `max_age`, the server asks the provider for a new sign-in and checks the answer, before it
touches an account. Sign-ins for a request without them are unchanged.

| Provider | Asked with | Says when the person signed in |
| --- | --- | --- |
| Microsoft | [`prompt=login`](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc) (credentials are always asked) | `auth_time`, when the app registration has that [optional claim](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference) |
| Google | `prompt=select_account`. Google has [no `prompt=login` or `max_age`](https://developers.google.com/identity/openid-connect/openid-connect) and [does not support asking again](https://developers.google.com/identity/siwg/security-bundle): it shows the account chooser, and a signed-in account may not be asked for a password | `auth_time`, when [session age claims](https://developers.google.com/identity/siwg/security-bundle) are on for the app |
| Apple | Nothing: Apple [documents](https://developer.apple.com/documentation/signinwithapplerestapi/request-an-authorization-to-the-sign-in-with-apple-server.) no such parameter | Not documented; used when it is there |
| OpenID Connect (`oidc`, `oidc2`, `oidc3`) | `prompt=login` and `max_age=0` | `auth_time`, required by the specification when `max_age` is sent |
| Other OAuth2 providers | Nothing: there is no common way | No |
| An organization's [identity provider](inbound-sso.md) | The same by issuer; SAML with `ForceAuthn` | `auth_time`; SAML `AuthnInstant` |

What Claviger does with the answer:

| The provider says | Default | With `requireAuthTime` |
| --- | --- | --- |
| A new sign-in (up to five minutes before the person left for the provider, for clocks that are off) | Accepted | Accepted |
| An older one: Microsoft, OpenID Connect | Refused | Refused |
| An older one: Google, Apple, SAML, which may not ask again | Accepted, with a warning in the log | Refused |
| Nothing | Accepted, with a warning in the log | Refused |

A refusal has `data.oauth2.code` `oauth2_not_fresh`, or `sso_error=not_fresh`, and the page says to sign out at the
provider first. **`requireAuthTime`** is off by default because it locks everybody out when the provider does not say.
Turn the claim on at the provider first, then the switch "Refuse a sign-in that is not proven new" in the provider's
settings (`"requireAuthTime": true` in its `extra`, or in the `config` of an organization's connection). **For
Microsoft, do both**: until then, a person at the browser who removes `prompt=login` from the Microsoft address gets
in through a live Microsoft session, and only a log line says that nothing was proven.

This includes a generic OpenID Connect provider (`oidc`, `oidc2`, `oidc3`) that leaves `auth_time` out although the
specification requires it after `max_age`: its sign-ins pass with a warning unless `requireAuthTime` is set.

The demand is read from the stored authorize request, and the request accepts a provider sign-in only if it was made
for that request, so changing the page's calls does not drop it.

### What an app can conclude about a sign-in

`prompt=login` and `max_age` are part of an address that the client sends the browser to, so the person at the browser
can remove them. An app that must know who is there checks its ID token:

- **`auth_time`** is always present: when the person signed in **to Claviger**. For a provider sign-in that is when they
  came back, even if the provider asked nothing.
- **`amr`** contains `fed` when a provider vouched for the person (`pwd` means that they typed a password here). The
  [registry of amr values](https://www.iana.org/assignments/authentication-method-reference-values/) has none for
  this; `fed` is the value Microsoft Entra ID uses. The `acr` of such a sign-in is unchanged.
- **`provider_auth_time`** (Claviger's own claim) is when the person signed in **at the provider**, as the provider
  says, in seconds like `auth_time`. It is absent when no provider was used or when the provider does not say.

After asking for a new sign-in, with `t` the moment the app sent the browser away and a few minutes for clocks:

1. `auth_time` before `t`: refuse, the demand was dropped.
2. No `fed` in `amr`: the person signed in anew.
3. `fed`, and `provider_auth_time` is not before `t`: the person signed in anew, at the provider.
4. `fed`, and `provider_auth_time` is older or absent: **not proven**. The app decides: accept it, or ask for something
   the provider cannot answer (a passkey, a PIN of the app).

**Microsoft with a single tenant's URLs:** besides the optional claim, `auth_time` needs the `openid` scope. Claviger
requests it for a demanded sign-in, and always with the multi-tenant URLs or an `idTokenEmailClaim`. An ordinary sign-in
with a single tenant's URLs asks for `User.Read` only, so it has no `provider_auth_time`: not proven, also when the
person removed the demand. Claviger does not add the scope there, because `openid` is
[a permission of its own](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc#the-openid-scope) and
Microsoft [asks for consent](https://learn.microsoft.com/en-us/entra/identity-platform/consent-types-developer#requesting-individual-user-consent)
to what nobody approved yet. A tenant that approved only `User.Read` could see a new prompt, or be blocked by it where
users may not consent. Grant admin consent for `openid` before an app demands new sign-ins there.

The provider's time is a claim of its own and not `auth_time`, because apps compare `auth_time` with their clock: with
an old or missing value they would refuse everybody who uses such a provider. A refresh and a silent sign-in repeat
all three values. Do not read a missing `provider_auth_time` as a failed sign-in: most providers never say.

To not depend on the address at all, set `requireFreshSignIn` on the client. Together with `requireAuthTime` on its
providers, that closes both edits: ours and the provider's.

**Nothing about the other accounts reaches a relying party.** The accounts are listed only on the chooser page,
which is same-origin and sits behind the `HttpOnly` cookie and the per-request browser binding (the chooser's
select and sign-out endpoints refuse any other browser). Accounts are named there by the opaque id of their
single sign-on row, never by record id; codes, tokens, errors and redirects carry only the account that was chosen.

The 12 hours are deliberately shorter than a Claviger session: the cookie lives in a browser that may be shared,
while the long-lived credential belongs to the relying party (and is bounded by the refresh rules below).

The page text of the chooser is in `chooserText` (`oidc/chooser.go`) and `STRINGS` at the top of its script, so it
can be translated in one place.

## Device authorization grant

For CLIs, TVs, kiosks and anything else without a usable browser (RFC 8628). Off by default: set
`allowDeviceFlow` on the client (admin UI: "Allow the device flow"). A public client needs no secret; a
confidential client authenticates with HTTP Basic at both endpoints.

1. The device calls `POST /oidc/device_authorization` (`client_id`, optional `scope`) and gets `device_code`,
   `user_code` (`XXXX-XXXX`), `verification_uri` (`https://<host>/oidc/device`), `verification_uri_complete`
   (the same with `?user_code=...`, for a QR code), `expires_in` (600) and `interval` (5).
2. The person opens the page (on a phone, say) and types the code, or follows the QR link. The code is
   normalised, so `bcdf ghjk`, `BCDFGHJK` and `BCDF-GHJK` are the same.
3. They sign in with the hosted sign-in page (password, passkey, authenticator app, captcha: exactly the same
   page and checks as `/oidc/login`), or, if the browser already has signed-in accounts, pick one on the
   [account chooser](#single-sign-on-and-the-account-chooser) (the device flow always shows it, even for a single
   account). The sign-in is added to the browser's single sign-on accounts.
4. The page shows the client name, the scopes and the account, with **Allow** and **Cancel**. **Approval is always
   explicit**, even for a first-party client and a signed-in browser, because a device code can be phished; the
   page warns about it. (Consent is not stored: every device authorization asks again.)
5. Meanwhile the device polls `POST /oidc/oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code` and the client credentials, and gets
   `authorization_pending`, `slow_down`, `access_denied`, `expired_token` or tokens: access token, ID token and,
   with `offline_access`, a refresh token.

Scopes are limited to what the client may use and always include `openid`. The tokens are ordinary ones: they
carry the `sid`, `acr`, `amr` and `auth_time` of the person's real sign-in, so revoking that Claviger session (or
signing out) ends them, and the refresh rules above apply.

**Storage.** `_oauthDeviceCodes` (system collection, superusers only, hashes hidden): one row per authorization
with the SHA-256 of the `device_code` and of the normalised `user_code` (never the codes), the client, scopes,
status (`pending`, `authenticated`, `approved`, `denied`, `consumed`), the poll state and, after sign-in, the
subject, `sid`, `acr`, `amr` and `auth_time`. It is separate from `_oauthRequests` because it is looked up by two
different secrets and carries poll state with a different lifecycle. Expired rows are purged with the other OIDC
tables when a new request comes in; an installation with no device traffic does no work.

**Limits and safety.**

- Codes: the `user_code` is 8 consonants (`BCDFGHJKLMNPQRSTVWXZ`: no vowels, no 0/O or 1/I/l; about 2.6e10
  possibilities) and lives **10 minutes**; the `device_code` is 128 random bits.
- Code entry on the verification page: **30 submissions per minute per IP**, and after **10 wrong or malformed
  codes in 15 minutes** an IP is refused (`429`, `Retry-After`) even for a right code. The counters are the
  persistent ones, so a restart does not refill them. Nothing is counted until a client exists.
- `/oidc/device_authorization`: 30 per minute per IP, 300 per client.
- Polling: faster than the interval gets `slow_down`, and the interval for that code grows by 5 seconds each time
  (up to 60). The token endpoint's own per-IP and per-client budgets apply on top.
- The first poll that sees an approval takes it: **one device_code, one set of tokens** (a later poll reads
  `expired_token`). An unauthenticated poll of a confidential client is refused (`401 invalid_client`) before it
  can use the approval up.
- The browser that enters the code is bound to the authorization by a cookie; a second browser cannot take it over,
  open the page for it, or finish its sign-in.
- Approve and Deny are audited (`oidc_device_approve`, `oidc_device_deny`, actor: the person, with the client,
  scopes and `sid`).
- If the person's session ends, the account is banned or leaves the client's organization between approval and
  the poll, the poll reads `access_denied`.

The page text is in `deviceText` (`oidc/device.go`) and `STRINGS` at the top of its script.

## Account deletion

An app that lets people create an account must let them delete it (App Store guideline 5.1.1(v)). An app that holds only an access token of this provider opens a hosted page for it. The access token is never enough: the person proves the deletion on the page. What happens then, and the settings, are in `docs/erasure.md`, "From an app".

```
POST /oidc/account-deletion/start
Authorization: Bearer <access token>
{"return_url": "app.example:/account-deleted", "state": "..."}

200 {"url": "https://auth.example.com/account/delete?request=...", "status_token": "...", "expires_in": 900}
```

`return_url` must be exactly one of the client's `accountDeletionUris`. Open `url` in the system browser sheet. Keep `status_token` on the app's server and never put it in a URL.

| Error | |
|---|---|
| 401 `invalid_token` | Expired, revoked, or the account is locked |
| 403 `unauthorized_client` | The client has no `accountDeletionUris` |
| 403 `forbidden` | The account cannot be deleted here |
| 400 `invalid_return_url`, `invalid_state`, `invalid_request` | `state` is at most 1000 bytes |
| 409 `last_guardian`, `last_owner`, `erasure_active` | See `docs/erasure.md`, "Refusals" |
| 429 `rate_limited` | 20 starts an hour for one account |

The page ends at `return_url` with `result` and the `state`: `deleted`, `pending` (an email to confirm, a grace period, or the job is still running), `cancelled` or `failed`. **Treat it as a hint**: anyone can open that address. Ask instead:

```
POST /oidc/account-deletion/status
{"status_token": "..."}

200 {"status": "deleted", "at": "2026-01-02T03:04:05Z"}
```

| `status` | Meaning |
|---|---|
| `waiting` | The page is open. Nothing has changed |
| `confirm_email` | Waits for the emailed link. Nothing has changed |
| `scheduled` | The account is locked; `at` is when it will be deleted. The person can still cancel |
| `processing` | The job is running |
| `deleted` | The account is gone; `at` is when. Also when an administrator deleted it, whatever the status was before; `at` can be missing then |
| `cancelled`, `expired` | Over. The account is untouched, or unlocked again |
| `failed` | Not deleted. `code` says why: a refusal above, `no_email`, `kept_recently` (kept less than a day ago, and no address for the link: try again after a day), `mail_failed`, `account_kept` (the sign-in still exists), `internal` |

An unknown token answers 404 `unknown_status_token`; so does an unconfirmed attempt after a restart of the server. Once the person has confirmed on the page, the token is in the database: it survives restarts, and nothing removes it. An app that holds data of its own deletes it only when the status is `deleted`.

An access token already issued stays a valid JWT until it expires (5 minutes). UserInfo, introspection and refresh refuse it as soon as the account is locked.

## Rate limits

The protocol endpoints have their own limits. They are **always on**, independent of Settings, Rate limits (like
the passkey login-begin throttle), and use the persistent counters, so a restart or a rollout does not refill a
spent budget. They do nothing, and write nothing, until the first client is registered.

| Endpoint | Per IP / minute | Per client / minute |
| --- | --- | --- |
| `/oidc/authorize` | 120 | 1200 |
| `/oidc/oauth/token` | 120 | 600 |
| `/oidc/oauth/introspect` | 600 | 1200 |
| `/oidc/revoke` | 60 | 300 |
| `/oidc/userinfo` | 300 | 60 per access token |
| `/oidc/device_authorization` | 30 | 300 |

Why these numbers: a congregation has a few hundred people behind one NAT address and a few relying parties
whose servers each share one address, so the per-IP budgets leave room for a Sunday morning but stop a loop or
a sweep within a minute. The introspection budget is high because a resource server holding opaque tokens may
call it per request. The per-client budget is a ceiling against a runaway client, not an abuse control: a client
id is public, so anyone could spend it, and it is therefore generous and only counted for registered clients.
UserInfo carries no client id, so its "client" budget is per access token.

**Failed client authentication** (a `401` from the token, introspection or revocation endpoint: wrong or missing
secret) is counted separately and is far stricter: **10 failures per 5 minutes per (IP, client)** and **30 per 5
minutes per IP**. When either is spent the three endpoints answer `429` before looking at the credentials, until
the window ends. The key is the pair, not the client alone, on purpose: a stranger who knows a client id cannot lock
the real client out by failing on purpose. (The token endpoint checks the authorization code before the client's
secret, so guessing a secret there needs a valid code; introspection and revocation check the client first.)

A refused request is `HTTP 429` with `Retry-After` (seconds) and `Cache-Control: no-store`. RFC 6749 has no 429
and the `slow_down` error of RFC 8628 is for device-flow polling, so the body uses the closest registered OAuth
error code, `temporarily_unavailable` (RFC 6749, 4.1.2.1):

```json
{"error":"temporarily_unavailable","error_description":"Too many requests. Retry after 31 seconds."}
```

`/oidc/authorize` is a browser navigation, so it answers with the hosted error page and the same status and
header. Budget refusals are logged by the application logger (`Info`; a client whose authentication keeps
failing is a `Warn`).

## Tokens and claims

- **Authorization code**: single use, valid for 1 minute, stored hashed. Using a code twice fails and revokes
  the tokens it produced.
- **Access token**: JWT, 5 minutes (or opaque). JWT claims: `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`,
  `client_id`, `scope`, `sid`, `collection`.
- **ID token**: 1 hour.
- **Refresh token**: opaque, 30 days, stored hashed, **rotated on every use**. Presenting a token that was
  already rotated is treated as theft: the whole chain is revoked and an audit entry is written. One exception,
  for a lost response: within **10 seconds** of a rotation (`RefreshReuseGrace`), and only while the pair it was
  rotated into has not been used, the same client may present the old token again. It gets a new pair, and the
  pair it never received is revoked. Once the new token has been used, or after the 10 seconds, the old token is
  reuse as before. A refresh
  also fails when the Claviger session behind it is revoked or expired, or the account is banned or deleted.
  **A refresh extends the session.** Each accepted refresh sets the Claviger session to end the collection's auth
  token duration from now, never later than **30 days after the sign-in** (an absolute cap, `MaxSessionLifetime`)
  and never earlier than it already ended. So an app in daily use keeps its user signed in for up to 30 days, then
  the user signs in again; an app that is not used for longer than the auth token duration loses the session. The
  cap is a constant, not a per-client setting (one knob fewer for a congregation; say so if a client needs its own).
  A revoked, expired or banned session is never revived by a refresh: the check comes first. The single sign-on
  cookie is not extended (12 hours from sign-in).

| Claim | Value |
| --- | --- |
| `sub` | The record id. |
| `collection` | The name of the auth collection (the pair is the identity). |
| `email`, `email_verified` | With the `email` scope. |
| `name`, `preferred_username`, `updated_at` | With the `profile` scope, when the collection has `name` / `username` fields. |
| `sid` | The Claviger session id (#93). Revoking the session ends the refresh chain. |
| `auth_time` | When the user finished signing in here (after the second factor, or on the return from a provider), in whole seconds. A refresh keeps it, and single sign-on repeats the old one: an app that needs a new one must send `prompt=login`. |
| `acr` | `urn:claviger:acr:passkey` (fresh passkey assertion), `urn:claviger:acr:mfa` (TOTP or MFA completed), `urn:claviger:acr:sms` (a code sent by text message), else `urn:claviger:acr:password`. Kept across refreshes. |
| `amr` | `["hwk","user"]` for a passkey; `["pwd"]`; `["pwd","otp","mfa"]` for password plus authenticator app; both methods plus `mfa` for collection MFA, such as `["pwd","otp","mfa"]` (`["pwd","mfa"]` for a session from before this was kept); `["otp"]` for email OTP; `["sms"]` for a code sent by text message ([sms-sign-in.md](sms-sign-in.md)); `["fed"]` for a provider or an organization's single sign-on. |
| `provider_auth_time` | When the person signed in at the provider, as the provider says. Absent when no provider was used or it does not say. See [what an app can conclude](#what-an-app-can-conclude-about-a-sign-in). |
| `phone_number`, `phone_number_verified` | With the `phone` scope, for a collection that signs in by text message ([sms-sign-in.md](sms-sign-in.md)). |

Access tokens are not revocable offline: a revoked session or ban stops refresh, userinfo and introspection at
once, but a JWT already issued stays valid until its 5 minutes are up. Use an opaque token plus introspection
for instant cut-off.

**Who may introspect.** Only the client a token was issued to can introspect it; any other client gets
`{"active":false}`. A resource server that validates opaque tokens by introspection must therefore introspect as
the client the token was issued to (the same `client_id` and secret as the app that asked for it), and should
still compare the `aud` (that client id) with its own. A resource server that is a different client from the app
cannot use introspection: use JWT access tokens and verify the signature, `iss`, `exp` and `aud` offline.

**Public clients.** A public PKCE client has no secret, and introspection needs client authentication, so the
opaque tokens of a public client cannot be introspected by any other client (nor by the client itself, which has
no secret to prove). Give public clients `accessTokenType: jwt` (the default). The cut-off then comes from the
5-minute lifetime, and from refresh, which stops at once on a revoked session or ban.

## Notes for client authors

- **Native apps and loopback redirects (RFC 8252, 7.3).** For a *public* client (the library treats it as a
  native app), a registered `http://127.0.0.1/callback` (or `localhost`, `[::1]`) also accepts the same path and
  query on any port: the app picks a free port at run time. Only loopback hosts qualify, the path and query must
  match exactly, and a registered `https` or custom-scheme URI is matched exactly as before. A *confidential*
  client is always an exact match, port included.
- **A failed PKCE check burns the code.** The authorization code is consumed by the first token request that
  presents it, whatever happens next: a wrong `code_verifier` or a wrong client secret leaves the code spent
  (`invalid_grant` afterwards), so a client that guesses cannot retry the same code and must start a new
  authorization. This is deliberate (single use, RFC 6749 4.1.2): it gives an attacker holding a stolen code one
  shot, not many. Presenting an already-used code a second time also revokes the tokens it produced.

## Signing keys

Keys live in `_signingKeys`, one active key per algorithm (`RS256`, `ES256`), created on first use. The JWKS
publishes the active keys and the retiring keys that are still inside their grace period.

```sh
claviger oidc rotate-keys                  # new key for every algorithm in use; old ones stay 7 days
claviger oidc rotate-keys --alg ES256 --grace 48h
```

or **Rotate keys** in the admin UI. The old key keeps verifying tokens it signed until its retirement time,
after which it leaves the JWKS (a later rotation deletes keys retired more than 30 days ago). Rotations are audited; the private key is
redacted from audit entries and never returned by an API.

## Logout

`/oidc/end_session?id_token_hint=...&post_logout_redirect_uri=...&state=...` revokes the Claviger session named
by the hint's `sid` (so every client holding that session loses its refresh chain), then redirects to the
registered `post_logout_redirect_uri`. Only that account signs out of the browser; its other accounts stay (see
[the chooser](#single-sign-on-and-the-account-chooser)).

The session in the hint always ends, also when the hint has expired. The hint may be older than the browser's current
sign-in, though. What else ends depends on whether the single sign-on cookie came along:

- **With the cookie** (the app sends the browser here), every sign-in of the hint's account in **this browser** ends,
  not only the one in the hint, if the hint was issued **in the last hour** (`iat`) or the request is a **POST from
  this site**. With an older hint in a GET, a newer sign-in only ends after the person confirms: the answer is a
  redirect to the confirmation page, which keeps the `post_logout_redirect_uri` and `state`. Any page can link to
  `end_session` with an ID token from the browser's history, and the cookie goes along; that must not end a sign-in
  the token does not name.
- **Without it** (a request from the app's server, a phone app's background call, a form or `fetch` POST from another
  site, which does not carry a `SameSite=Lax` cookie), only the session in the hint ends. An ID token is not proof
  of who is asking, so an old or stolen one never signs out the account's other browsers and devices.

So send the browser to `end_session` with a GET navigation, as the RP-Initiated Logout specification describes, and
use a background call only as an addition. Send the ID token of the last refresh: then nobody is asked anything. An
app whose ID token names the browser's current sign-in is never asked either, however old the token is. The hint works in a form POST body with nothing else, and after it has
expired. One signed with a key that has been rotated out (after its grace period) answers 400 and ends nothing.

A device that was approved from the browser's sign-in ([device grant](#device-authorization-grant)) carries the `sid`
of that sign-in, so it signs out with it, and an approval that the device has not collected is void.

Without an `id_token_hint` nothing identifies the
account, so a confirmation form is shown, which says that it signs out of every app in this browser; once the person confirms, every account of the browser signs out and the
redirect happens.

## Audit

- Client and key changes (create, update, delete, rotation) are audited like any record change.
- A granted consent is audited (actor: the user).
- Refresh-token reuse, authorization-code reuse and RP-initiated logout write `oidc_revoke_family` /
  `oidc_logout` entries (one per account that signs out); the device flow writes `oidc_device_approve` /
  `oidc_device_deny`.
- Token issuance is **not** audited (too noisy); the token tables are written with plain SQL like `_sessions`.

## Example: oauth2-proxy

```
--provider=oidc
--oidc-issuer-url=https://auth.example.com/oidc
--client-id=<clientId> --client-secret=<clientSecret>
--redirect-url=https://app.example.com/oauth2/callback
--code-challenge-method=S256
--scope="openid profile email"
```

## Limitations (milestone 1)

- No DPoP, PAR, dynamic client registration, `client_credentials`, back-channel logout or
  token exchange.
- A browser keeps at most 5 accounts; the JS SDK has no multi-account store yet (the chooser covers the hosted
  pages only).
- The device flow has no notification of the device when the person cancels (it polls and reads `access_denied`),
  and a confidential client must authenticate with HTTP Basic when it polls.
- The hosted pages are localized like the other hosted pages ([localization.md](localization.md)). Email OTP is not offered on the hosted page; a code by text message is ([sms-sign-in.md](sms-sign-in.md)).
- The library logs through the process-global `slog` default (it ignores its `WithLogger` option), and the only
  way to route that into the application logger is to replace the global default, which would also capture every
  other package's `slog` output. Claviger does not do that: the library's lines (protocol errors such as a bad
  `redirect_uri`) go to the process's standard slog destination, while Claviger's own OIDC log lines (rate limits,
  failing client authentication, key and single sign-on problems) use the application logger.
- Formal OpenID conformance (the Basic OP profile) has not been run yet. The runbook, a test-instance bootstrap
  script and a manual CI job are in `docs/oidc-conformance.md`; running the suite needs a public https hostname
  per run and a browser driver for the sign-in page, neither of which exists yet.
