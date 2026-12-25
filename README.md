<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo/lockup-horizontal-dark.svg">
    <img src="brand/logo/lockup-horizontal.svg" alt="Claviger" width="360">
  </picture>
</p>

<p align="center"><b>Open the right doors.</b><br>
A self-hosted backend in one file, with passkeys and identity built in.<br>
<a href="https://claviger.app">claviger.app</a></p>

---

**Claviger** (*KLAV-ih-jer*, Latin for "key-bearer") is an open-source backend built on
[PocketBase](https://pocketbase.io): a single Go binary with an embedded SQLite database,
realtime subscriptions, file storage, an admin dashboard and REST APIs. Claviger adds what
PocketBase leaves out: passkeys, an OpenID Connect provider, organizations, an audit log,
field encryption, and tools for congregations and for GDPR. Production container packaging
keeps SQLite safe during rolling deploys.

It is built for two kinds of users:

- **Developers and self-hosters** who like PocketBase and need real identity: passkeys, an
  OpenID Connect provider, organizations with SCIM, scoped API keys, and an audit log.
- **Congregations, parishes and dioceses**, which organize people as households, guard
  children's data, and keep records that must never be edited. Claviger is the first backend
  designed around those needs. It is for any denomination.

> **Status:** early. Everything PocketBase does works, plus the features listed below as
> shipped. The roadmap at the end lists what is not built. Where a guide says a topic needs
> local legal review, take that seriously: Claviger is software, not legal advice.

## What ships today

Everything in PocketBase still works: collections, API rules, realtime, files, email and
password, OTP, OAuth2 with about 30 providers, MFA, the admin UI, backups, and Go and
JavaScript hooks. Every feature below is off, or has no effect, until you configure it.

### Identity

| Feature | Notes |
|---|---|
| Passkeys (WebAuthn) | Register, sign in, manage and revoke per auth collection; counts as an MFA factor. See [Passkey API](#passkey-api). |
| Passkeys on your own domain | A collection can bind its passkeys to its own domain (`webauthn.rpId`) while sign-in keeps running on the Claviger host, using related origin requests: [docs/passkey-domains.md](docs/passkey-domains.md) |
| Passkey-only collections, step-up, passkey reset | Collections that accept no password, a fresh passkey check for sensitive actions, email recovery that clears passkeys ([#73](../../issues/73)) |
| OpenID Connect provider | Authorization code, refresh and device flows under `/oidc`, plus the account chooser: [docs/oidc.md](docs/oidc.md) |
| Church software SSO presets | Client templates and setup guides for Church Online Platform, MinistryPlatform, Blackbaud ID and a generic app, with a vendor survey. The guides are written from public documentation and are **not yet verified end to end**: [docs/sso](docs/sso/README.md) ([#85](../../issues/85)) |
| TOTP and backup codes | Authenticator-app second factor for users and superusers, enforced once enrolled ([#90](../../issues/90)) |
| Captcha and persistent rate limits | Turnstile, hCaptcha or reCAPTCHA; counters survive restarts. See [Captcha and rate limits](#captcha-and-rate-limits) |
| Bans, session revocation, impersonation | Superuser tools, audited ([#93](../../issues/93)) |
| Scoped API keys | Per-key scopes; read-only on organization data ([#95](../../issues/95)) |
| Localized pages and emails | Nine languages, right-to-left support: [docs/localization.md](docs/localization.md) |
| Accessible hosted pages | Larger text, high contrast, keyboard and screen reader use: [docs/accessibility.md](docs/accessibility.md) |
| Organizations and roles | Members, roles, tags, invitations, nested orgs and transfers: [docs/orgs.md](docs/orgs.md) |
| SCIM 2.0 | Provision members from Entra ID or Okta: [docs/scim.md](docs/scim.md) |
| Enterprise single sign-on | An organization's own OpenID Connect or SAML 2.0 provider (Okta, Entra ID, Google Workspace), DNS-verified domains, home-realm discovery, just-in-time accounts, group-to-role mapping: [docs/inbound-sso.md](docs/inbound-sso.md) |

### Trust and operations

| Feature | Notes |
|---|---|
| Audit log | Append-only, with optional read audit for flagged collections: [docs/audit.md](docs/audit.md) |
| Field encryption | Encrypted text and JSON fields, KEK sources, rotation: [docs/field-encryption.md](docs/field-encryption.md) |
| Signed webhooks | Standard Webhooks signatures, retries: [docs/webhooks.md](docs/webhooks.md) |
| Encrypted backups | AES-256-GCM, restore verification: [docs/backup-encryption.md](docs/backup-encryption.md) |
| OpenTelemetry and metrics | OTLP/HTTP logs, traces and metrics; Prometheus text at `/api/metrics`. See [Telemetry](#telemetry) |
| SQLite-safe rollouts | `entrypoint.sh` hands the database from the outgoing to the incoming container; an opt-in built-in handover (`serve --handover`) does the same in the binary: [docs/handover.md](docs/handover.md) |
| Container packaging | Multi-stage `Dockerfile`, `docker-compose.yml`, optional Litestream replication |
| PostgreSQL | Supported, opt-in data store (16 and 17); several replicas only on PostgreSQL; no zip backups: [docs/datastores.md](docs/datastores.md) |
| CockroachDB, MySQL, SQL Server | CockroachDB (`cockroach://`) is supported on one replica; MySQL 8 (`mysql://`) and SQL Server 2019+ / Azure SQL (`sqlserver://`) are experimental; MariaDB is not supported yet: [docs/datastores.md](docs/datastores.md) |
| libSQL (sqld, Turso) | Experimental data store over HTTP, no shared file system for the data database (`libsql://` or `http(s)://`, token in `CLAVIGER_DB_AUTH_TOKEN`); one replica; no zip backups: [docs/datastores.md](docs/datastores.md) |

### Congregations

| Feature | Notes |
|---|---|
| Households | Shared contact data and guardian-managed children: [docs/households.md](docs/households.md) |
| Safeguarding credentials | Access to children's data ends when a credential expires: [docs/credentials.md](docs/credentials.md) |
| Staff-assisted recovery | Short codes vouched for by staff: [docs/recovery.md](docs/recovery.md) |
| Diocese hierarchy and transfers | Nested orgs, opt-in oversight rules, consented transfers, org-scoped role tags: [docs/orgs.md](docs/orgs.md) |
| Pastoral notes | Locked rules, two-person break-glass access, expiring prayer requests: [docs/pastoral-notes.md](docs/pastoral-notes.md) |
| Children's check-in | Family pickup codes, guardian passkey release, kiosks, do-not-release flags, an append-only log: [docs/checkin.md](docs/checkin.md) |
| Permanent registers | Final entries cannot be edited; corrections are annotations; restriction of processing (GDPR Article 18) and optional anonymization of old entries: [docs/registers.md](docs/registers.md) |
| SMS | Twilio or a generic webhook: [docs/sms.md](docs/sms.md) |

### Data protection (GDPR)

| Feature | Notes |
|---|---|
| Data map | Every collection and what it holds about people: [docs/data-map.md](docs/data-map.md) |
| Personal data export | One ZIP per person, driven by the data map: [docs/data-export.md](docs/data-export.md) |
| Consent records | What was agreed, when, on which wording, by whom: [docs/consent.md](docs/consent.md) |
| Retention and legal holds | Daily retention job, holds that block deletion: [docs/retention.md](docs/retention.md) |
| Erasure | Confirmed requests, a grace period, holds and registers respected, audit scrub, re-erasure after a restore: [docs/erasure.md](docs/erasure.md) |
| Admin screens | Data map, requests, holds, retention and consent in the admin UI under Data protection |
| Administrator guide and templates | Day-to-day guide for the parish data-protection lead, a DPIA template and an Article 30 record template (templates, not legal advice): [docs/gdpr/admin-guide.md](docs/gdpr/admin-guide.md) |

Retention periods, pastoral disclosure and the interaction of permanent registers with
erasure all need local legal review. The guides say so where it applies.

## Roadmap

Not built yet, or not finished. Labels and details are in the [issues](../../issues).

- Enterprise inbound SSO is built; testing it against a real Okta and Entra ID tenant is what remains of [#92](../../issues/92).
- The church software SSO guides need two vendors verified end to end ([#85](../../issues/85)).
- The built-in handover is opt-in; making it the default and deleting the entrypoint's copy is what remains of [#72](../../issues/72).
- Owner-held key vault ([#86](../../issues/86)). Design spike: [docs/spikes/86-6-owner-key-vault.md](docs/spikes/86-6-owner-key-vault.md).
- Data stores beyond SQLite, PostgreSQL and CockroachDB: MySQL, SQL Server and libSQL are experimental, MariaDB is not supported yet ([#106](../../issues/106)).

## Quick start

```sh
docker compose up --build
```

Then open the dashboard at `http://127.0.0.1:8090/_/` and check
`http://127.0.0.1:8090/api/health`.

### Container image

Each version tag publishes a multi-arch image (linux/amd64, linux/arm64) to
`ghcr.io/doodlemania2/claviger`:

| Tag | Points at |
|---|---|
| `1.2.3` | that release |
| `1.2` | the newest patch of 1.2 |
| `latest` | the newest stable release (pre-releases such as `1.2.3-rc.1` get only their exact tag) |

Pin by digest in production (`ghcr.io/doodlemania2/claviger@sha256:...`). The image runs
`/usr/local/bin/claviger` through `entrypoint.sh`, with data in `/pb_data` and the handover
described below. It serves at the root path of its host name: it cannot run under a URL
path prefix such as `https://example.org/auth/`, so give it its own host name. Until the
first release is tagged, build it yourself with `docker compose up --build` above.

Or build and run the binary directly (Go 1.27+):

```sh
cd examples/base && go run main.go serve
```

### Running in production

Claviger is SQLite: **run exactly one instance** against a data directory on durable
storage. On a container platform that starts the new container before stopping the old one,
the entrypoint's handover keeps the two from writing at once. On network storage, use NFS,
not SMB; SMB lacks the byte-range locks SQLite's WAL mode needs.

### Deploy

Copy-paste templates live in [`deploy/`](deploy/). Each folder has its own README.

| Platform | Folder |
|---|---|
| Docker Compose, optional Caddy HTTPS and Litestream | [`deploy/docker-compose`](deploy/docker-compose) |
| Fly.io | [`deploy/fly`](deploy/fly) |
| Kubernetes | [`deploy/kubernetes`](deploy/kubernetes) |
| Azure Container Apps (Bicep, NFS) | [`deploy/azure-container-apps`](deploy/azure-container-apps) |

All of them run a single instance. Passkeys need HTTPS and a host name you do not
change later.

## Passkey API

Enable passkeys on an auth collection (`webauthn.enabled`), then:

```
POST   /api/collections/{collection}/auth-with-webauthn/register-begin
POST   /api/collections/{collection}/auth-with-webauthn/register-finish
POST   /api/collections/{collection}/auth-with-webauthn/login-begin
POST   /api/collections/{collection}/auth-with-webauthn/login-finish
GET    /api/collections/{collection}/auth-with-webauthn/credentials
DELETE /api/collections/{collection}/auth-with-webauthn/credentials/{credentialId}
DELETE /api/collections/{collection}/auth-with-webauthn/credentials-by-record/{recordId}
```

`register-begin` needs more than the bearer token, so a stolen session cannot plant a passkey
(a passkey skips an enrolled TOTP). Send the current `password` (not needed for a first
passkey within 5 minutes of signing in; an account created by SSO, a code or SCIM may have no
password it knows, so use a fresh passkey instead), and `totpCode` (a code or a backup code) when the
account has TOTP; a passkey verification of the last 5 minutes needs neither. An account
that cannot use a password (a passkey-only or OTP-only collection) must have signed in within
5 minutes (403, "sign in again"), and a second passkey needs the passkey step-up. The
owner is emailed whenever a passkey is added. Passkey reset (`confirm-passkey-reset/begin`)
likewise takes `totpCode` for an account with TOTP.

Set `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGINS` to scope passkeys to a parent domain while
the server runs on a subdomain; otherwise they follow the app URL.

## Captcha and rate limits

Off until you use them. In Settings > Captcha, choose Turnstile, hCaptcha or reCAPTCHA, enter
the keys, and switch on the actions that need it (sign-up, sign-in, OTP and reset requests,
passkey login). Clients send `X-Captcha-Token` or a `captchaToken` body field; a rejected
token is a `400` with `data.captchaToken.code` of `captcha_failed`. If the provider is
unreachable, requests pass by default so an outage cannot lock people out; set `failClosed` to
refuse them. Only a real provider failure counts as an outage: a token longer than 8 KiB is a
`captcha_failed` without a provider call, and a client that drops its connection mid-request does not
cancel the check. Rate limit counters are kept in `auxiliary.db`, so a restart does not reset them.

**Security headers.** Responses carry the usual hardening headers. `Strict-Transport-Security`
(`max-age=15552000`, no `includeSubDomains`, no `preload`) is sent only on requests that arrived over
HTTPS; set `CLAVIGER_HSTS=off` to omit it when the hostname is shared with plain-HTTP services.

**Account lockout** protects short secrets such as numeric PINs, which a per-IP limit does not:
set `accountLockout.maxFailures` (0 = off, up to 100) and `accountLockout.windowSeconds` (default
900, up to 86400) through the settings API. After that many failed `auth-with-password` calls for
one identity inside the window, the identity gets `429` with `Retry-After` until the window ends,
even for the right password; a success clears the count, except when several replicas share the counters, where a success does not reset them and the count simply expires with the window. The count is kept per collection and
submitted identity whether or not the account exists, so the answer reveals nothing about who is
registered, and it survives restarts. Someone who knows an identity can lock it for one window.

## Provisioning keys

An API key can never write an auth collection, except with the scope `provision:<auth collection>`
(the API key scope list otherwise holds `*` and `collection:<name>:read|write`). It lets a backend
create accounts and choose their passwords without holding a superuser token, and nothing more: only
`POST /api/collections/<c>/records` (not `verified`, `tokenKey` or `id`) and
`PATCH /api/collections/<c>/records/<id>` with a JSON body of just `password` and
`passwordConfirm`. It cannot change an email, delete, or touch another collection, and `*` does not
grant it. The companion scope `manage:<auth collection>` allows `PATCH` with a JSON body of just `email`
and `DELETE` of a record, nothing else. A key-made email change clears `verified`, rotates the token key
and removes the record's OAuth2 links, so the new address must be proven again. The scope
`phone:<auth collection>` allows `PATCH` with a JSON body of just the collection's `smsOtp` phone field
(the number is not trusted afterwards: see [docs/sms-sign-in.md](docs/sms-sign-in.md#changing-a-number-from-your-backend)). Collection rules still run as the key's owner afterwards, so a user owner needs rules that
allow those two writes. A collection whose auth rule requires `verified` will refuse accounts made
this way, because a key cannot set it.

**Only a superuser can own a key with one of the three scopes** (`provision:`, `manage:`, `phone:`).
Creating one as any other account is refused with `400`, and a key row that exists for another owner
loses those scopes whenever it is used (every request that needs them is `403`). Run the backend's keys
from a dedicated service superuser, and give them an expiry of one year at most.

### Key lifetime

A key dies with its owner. Whenever the token key of the owning account changes, every key the account
owns is revoked in the same transaction as the change: if the revoke fails, the change fails. Superusers
are no exception. The rows stay for the audit trail, and the key list shows them as revoked. A revoked
key is never restored. These are the triggers, and nothing else revokes a key:

- a password change (including saving the same password again: the new hash rotates the key);
- an email change;
- a ban (permanent: lifting the ban does not bring the keys back, and a banned account's keys do not
  authenticate while the ban lasts);
- a passkey reset confirmed with the emailed link;
- an erasure of the account (the account is anonymized, which rotates the key);
- invalidating all tokens of an account (`invalidateAllTokens` on `POST /api/sessions/revoke-all`);
- "sign out everywhere": the account's own `POST /api/sessions/revoke-others` and an administrator's
  `POST /api/sessions/revoke-all`, in every variant, with or without `invalidateAllTokens`;
- an account takeover: the credentials of the earlier registrant are removed, and their keys are
  deleted rather than revoked;
- any other save that rotates the account's token key (verifying an account that has OAuth2 links, a
  key-made email or number change).

Deleting the account deletes its keys. Signing in, refreshing a token and using a key do not touch the
token key, so they revoke nothing. A key whose owner collection is recorded by name instead of by id does
not authenticate. A daily job also removes the key rows of owners deleted before this rule existed;
those keys could never authenticate.

Never run `claviger superuser upsert` or `claviger superuser update` against a service superuser that
owns keys: saving a password, even the same one, produces a new hash, rotates the token key and revokes
every key of that account. Rotating the password of such an account means minting its keys again.

So that a password change of a person does not take a backend down:

- Mint the backend's keys on a dedicated service superuser that nobody signs in as, one per backend.
- Give every key an expiry of one year at most, and rotate it before then.
- Existing keys of an account whose password will change (for example the `provision:`/`manage:` keys of
  a backend, owned by an operator's superuser) must be minted again from the service superuser before the
  owner's next password change, or they stop working at that moment.

## Telemetry

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export logs, traces and metrics over OTLP/HTTP. Without
it, nothing is exported. `OTEL_TRACES_EXPORTER=none`, `OTEL_METRICS_EXPORTER=none` and
`OTEL_SDK_DISABLED=true` switch signals off. Set `CLAVIGER_METRICS_TOKEN` to serve
Prometheus text at `GET /api/metrics` with that bearer token; without it the route returns
404. `CLAVIGER_SIGNIN_APPS` splits the sign-in counter by app: see
[docs/telemetry.md](docs/telemetry.md).

## SDKs and compatibility

Claviger keeps PocketBase's HTTP API, so the official
[JavaScript](https://github.com/pocketbase/js-sdk) and [Dart](https://github.com/pocketbase/dart-sdk)
SDKs work unchanged. Passkey endpoints are plain REST calls on top.

Claviger can also be used as a Go framework, the same way as PocketBase
([Extend with Go](https://pocketbase.io/docs/go-overview/)). The Go module path is
`github.com/doodlemania2/claviger`:

```sh
go get github.com/doodlemania2/claviger
```

## Upstream

Claviger follows PocketBase releases. Upstream now lives at
[ganigeorgiev.com](https://ganigeorgiev.com/pocketbase/pocketbase). `master` is the one trunk,
and each upstream release is merged in by pull request. The procedure and sync status are in
[FORK_SYNC.md](FORK_SYNC.md).

## Development

```sh
make test     # go test ./...
make lint     # golangci-lint
cd ui && npm install && npm run build   # admin UI; commit the regenerated ui/dist
```

## Brand

Logo, colors, typography and voice guidelines are in [`brand/`](brand/).

## License and credit

MIT, like PocketBase. See [LICENSE.md](LICENSE.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Claviger is built on [PocketBase](https://pocketbase.io) by Gani Georgiev ([source](https://ganigeorgiev.com/pocketbase/pocketbase)). Its architecture,
developer experience and steady maintenance make this project possible. Changes that would
help every PocketBase user are offered upstream first. Claviger is an independent project and
is not affiliated with or endorsed by PocketBase.
