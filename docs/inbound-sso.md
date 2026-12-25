# Enterprise single sign-on (inbound identity providers)

An organization (#79) can connect its own identity provider, prove that it owns its email domains, and have its people sign in to Claviger through that provider. This is the reverse of [docs/oidc.md](oidc.md): there Claviger is the provider, here it is the relying party.

With no connection created nothing changes: the new collections stay empty, the sign-in page asks nothing extra, and no password sign-in is refused.

Two connection types are built: OpenID Connect (`oidc`) and SAML 2.0 (`saml`, see [SAML 2.0](#saml-20)). Both run through the same engine (see [Adding a connection type](#adding-a-connection-type)).

## How it fits together

| Piece | What it does |
|---|---|
| Connection (`_ssoConnections`) | One upstream provider of one organization: type, issuer, client id and secret, scopes, role mapping, `enabled`, `ssoRequired`, `jit` |
| Domain claim (`_ssoDomains`) | A domain an organization claims for a connection, proven by a DNS TXT record. Only a **verified** claim routes anyone |
| Flow (`_ssoFlows`) | Short-lived state of a sign-in in progress (minutes, hashes only) |
| Home-realm discovery | `name@example.org` on the sign-in page goes to the verified domain's connection; every other address signs in as before |
| Provisioning | The account is found, linked or created, and the person becomes a member of the organization with a role from their groups |

All three collections are hidden system collections with null rules (superusers only through the records API), are on the API-key forbidden list, and are registered in the data map. Managing them is done with the routes below.

## Setting it up

1. **Create a connection** (org owner or admin, or a superuser): `POST /api/orgs/{id}/sso/connections`. Start from a [preset](#presets). The connection is created disabled.
2. **Register Claviger at the provider.** The redirect URI is `<application URL>/api/sso/callback` (the same for every connection; `GET /api/orgs/{id}/sso/presets` returns it). Set **Settings > Application URL**: the callback URL is built from it.
3. **Check it**: `POST .../connections/{cid}/test` fetches and validates the provider's discovery document.
4. **Claim the domain**: `POST /api/orgs/{id}/sso/domains` with `{"domain": "example.org", "connection": "<id>"}`. The answer carries the record to publish:

   ```
   example.org.   TXT   "claviger-verification=<token>"
   ```

   If the DNS host cannot hold a second TXT record at the apex, publish the same value at `_claviger.example.org` instead. Both names are checked.

   The lookup uses the system resolver. Where that resolver cannot see the public record (split-horizon DNS), set `CLAVIGER_SSO_DNS_SERVER` to the DNS server to ask instead (`host` or `host:port`, port 53 by default; an operator setting).
5. **Verify**: `POST .../domains/{did}/verify`. It answers `verified: true` once the record is visible; until then it answers `verified: false` and you can call it again as DNS propagates. **Keep the record published**: it is checked again every day (see [When the DNS record disappears](#when-the-dns-record-disappears)).
6. **Enable** the connection: `PATCH .../connections/{cid}` with `{"enabled": true}`.

An unverified claim, a disabled connection and an archived organization are never routed. A domain can be **verified for one organization only**; a second organization that publishes a valid record for the same domain gets 409 `domain_taken`.

## Routes

Management needs an owner or admin of the organization (or a superuser); a member gets 403, a stranger 404. API keys can read but never change. Every change is audited with the actor and `meta.orgId`; the client secret is redacted in the log and never returned by any route (`hasSecret` says whether one is set).

| Route | |
|---|---|
| `GET /api/orgs/{id}/sso/presets` | provider presets, the connection types, the callback URL |
| `GET`, `POST /api/orgs/{id}/sso/connections` | list, create |
| `GET`, `PATCH`, `DELETE /api/orgs/{id}/sso/connections/{cid}` | view, change, delete (its domain claims go with it) |
| `POST /api/orgs/{id}/sso/connections/{cid}/test` | check the provider's discovery document or metadata |
| `GET`, `POST /api/orgs/{id}/sso/connections/{cid}/saml/keys` | the certificates of a SAML connection; `{"action"}`: `create`, `rotate`, `activate`, `retire` |
| `GET`, `POST /api/orgs/{id}/sso/domains` | list, claim |
| `POST /api/orgs/{id}/sso/domains/{did}/verify` | look for the TXT record |
| `DELETE /api/orgs/{id}/sso/domains/{did}` | release a claim |

Connection fields: `name`, `type` (`oidc`), `enabled`, `ssoRequired`, `jit` (default true), `issuer` (a pasted `.../.well-known/openid-configuration` is trimmed to the issuer), `clientId`, `clientSecret` (write-only), `scopes` (array, must include `openid`; default `openid email profile`), `groupsClaim` (default `groups`; a dotted path such as `realm_access.roles` reads a nested claim), `roleMapping` (`{"<group>": "<role>"}`), `defaultRole`, `config` (type-specific settings, unused by OIDC). A connection also carries `notices`, a list of `{code, message}` an administrator should act on (see [When the provider withholds the groups](#when-the-provider-withholds-the-groups)).

The client secret is stored encrypted (AES-256-GCM, the key of the encrypted settings) when `--encryptionEnv`/`PB_ENCRYPTION_KEY` is configured, and as given otherwise, like webhook secrets. Set the key in production.

### The sign-in routes (public)

| Route | |
|---|---|
| `POST /api/sso/discover` | `{email}`: `{"sso": false}`, or `{"sso": true, "connection", "name", "required", "collection", "url"}` |
| `GET /api/sso/start` | `?connection=&returnTo=&login_hint=`: sends the browser to the provider |
| `GET`, `POST /api/sso/callback` | the provider's redirect URI |
| `POST /api/sso/exchange` | `{code}`: the one-time code for the ordinary auth response (`token` and `record`) |

`returnTo` must be a path on this server (or an absolute URL on the application's origin); anything else is refused. After the provider answers, the browser is sent to `returnTo` with `sso_code=<code>` (success) or `sso_error=<code>` (failure), and the page POSTs the code to `/api/sso/exchange`. The hosted sign-in page (`/oidc/login`) does all this by itself. A single-page app on the same origin can do the same.

## What happens at sign-in

1. **Discovery.** On the hosted sign-in page, leaving the identity field with an address at a verified domain shows a "Continue with *connection name*" button (and, when SSO is required, hides the password field). The page never auto-redirects while the person is typing.
2. **Start.** A `_ssoFlows` row holds the state (hashed), nonce and PKCE verifier. The browser gets an `HttpOnly`, `SameSite=Lax` binding cookie scoped to `/api/sso`; only its hash is stored. The authorization request is the code flow with PKCE (S256), `state` and `nonce`.
3. **Callback.** The state is looked up and deleted (it works once), must match the binding cookie, and expires after 10 minutes. The code is exchanged at the token endpoint with the client secret, and the **ID token is verified** before any claim is believed: signature against the provider's JWKS (asymmetric algorithms only: RS/PS/ES/EdDSA, never `none` or HMAC), `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` (2 minutes of skew), `nonce`, `sub`. The userinfo endpoint is not used.
4. **Account.** See [Accounts](#accounts-and-linking). A one-time code (2 minutes, hash stored) bound to the same browser is handed back to the page.
5. **Exchange.** The page POSTs the code; the response is the ordinary Claviger auth response, so sessions, bans, login alerts and the collection's MFA rules apply exactly as for an OAuth2 sign-in (`authMethod` is `oauth2`).

Failures send the browser back with an `sso_error` code (`email_unverified`, `linked_elsewhere`, `address_lapsed`, `no_account`, `domain_not_verified`, `invalid_token`, `other_browser`, `expired`, ...) and write an `sso_login_failed` audit entry; the hosted page shows a translated message for the ones a person can act on.

An app that asks for a new sign-in (`prompt=login`, `max_age`) gets one from the identity provider too: `prompt=login` and `max_age=0`, or `ForceAuthn` for SAML. A session that an OpenID Connect provider already had is refused with `sso_error=not_fresh`. A SAML provider that ignores `ForceAuthn`, and a provider that does not say when the person signed in, are accepted with a warning in the log, unless "Refuse a sign-in that is not proven new" is on for the connection (`requireAuthTime` in its `config`). See [oidc.md](oidc.md#a-new-sign-in-at-a-provider).

## Accounts and linking

The accounts live in the organization user collection (`CLAVIGER_ORGS_USER_COLLECTION`, default `users`). Rules, in order:

1. **The email must be at a verified domain of this connection.** Otherwise the provider could assert any address, including that of an administrator of another organization (`domain_not_verified`).
2. **An account already linked to this connection and subject** is the person. The email is not consulted, so a changed address does not lock anyone out. The link is an ordinary `_externalAuths` row (provider `sso:<connection id>`, provider id = the subject), so it shows in the person's linked sign-ins and is covered by data export and erasure.
3. **An existing account with that email** is linked only when the provider **vouches for the address**: `email_verified: true`, or Entra's `xms_edov`. Otherwise the sign-in is refused (`email_unverified`) and nothing is linked. An account that is already linked to the single sign-on of **another organization** is refused as well (`linked_elsewhere`, see [below](#when-somebody-else-owns-the-domain-now)). An account whose own email was never verified (someone may have registered the address first) is taken over for its owner: marked verified, password replaced with a random one, tokens revoked.
4. **Otherwise an account is created** (just-in-time) when `jit` is on (`no_account` when off). It gets a random password (the person can set one through a reset, unless `ssoRequired`), the provider's name when the collection has a `name` field, and `verified` as the provider reported it. A collection with other required fields makes creation fail (`provision_failed`): use a collection whose only required fields are the standard ones.
5. **Membership and role.** The person becomes a member with `source: "sso"`. The role is the highest-ranked role that any of their groups maps to in `roleMapping`; with no match, `defaultRole`; with none, `member`. Single sign-on **never assigns `owner`** (validated at save and again at sign-in). An `sso` member follows the mapping at every sign-in (a demotion is an `sso_role_sync` audit entry); a member added by hand, invitation or SCIM keeps their role. A suspended member stays suspended. The usual guards apply (the last owner cannot be demoted).

Mapping matches group values exactly (case-sensitive).

### When the provider withholds the groups

"This person is in no group" and "I am not telling you the groups" look alike, and only the first may take a role away.

| The provider says | Recognized by | An existing `sso` member | A new member |
|---|---|---|---|
| no groups | the claim or attribute is absent or empty | follows the mapping: falls back to `defaultRole` | `defaultRole` |
| too many groups (Entra ID **overage**: over 200 in a token, over 150 in SAML) | OpenID Connect `_claim_names` for the groups claim, or `hasgroups`; SAML: the attribute `http://schemas.microsoft.com/claims/groups.link` | **keeps the role they have, for 3 days** | the lowest of `defaultRole` and the mapped roles |
| Google over OpenID Connect, which has no groups | the issuer, with a `groupsClaim` other than `hd` | **keeps the role they have** | the lowest of `defaultRole` and the mapped roles |

**Three days.** A person can often put themselves over the provider's limit, with groups that anyone may create or join. So a role above `defaultRole` lasts at most 3 days after the provider last listed that person's groups. After that it is dropped to `defaultRole`, at the next sign-in or by the daily job (04:41 server time) when there is none, with an `sso_role_sync` audit entry (`meta.reason: "groups_withheld"`). Somebody who signs in less often than that is demoted at their first sign-in without groups. When the groups are listed again, the mapping applies again. For a membership from before this rule the 3 days start at its first sign-in without groups. Owners are never touched, so an organization cannot lose its last one this way.

In the last two rows every sign-in writes an `sso_groups_withheld` audit entry and the log gets a warning. The connection carries a notice in the API and the admin UI: `groups_overage` names the people (up to 5) with their role and the day their groups were last listed; `groups_overage_demoted` names the ones who lost a role, and which; both go away when the groups are listed again; `groups_unsupported` is about the connection. Nothing changes for a connection without a `roleMapping`. The limit does not apply to Google: nobody can switch themselves into that state, and a higher role there was given by hand.

To fix the cause at the provider: in Entra ID emit only the "groups assigned to the application", or map on **app roles** (`groupsClaim: "roles"`), which have no overage. For Google groups use the SAML connection type. Claviger does not look the groups up through Microsoft Graph: that needs an application permission to read the directory, granted by a tenant administrator.

## When the DNS record disappears

Every verified claim is looked up again once a day (04:41 server time), at both names.

- **The record is there**: nothing happens.
- **No usable answer** (a timeout, SERVFAIL): nothing changes. Only an answer that does not contain the record counts as missing.
- **The record is missing**: a grace period of **30 days** starts. Single sign-on keeps working. From the second check in a row on, the organization's owners and admins get an email (and the superusers, when none of them has an address outside the domain): at once, every 7 days, and 2 days before the end. The claim shows `missing` (`since`, `lapsesAt`, `warnings`) and the TXT value to publish again. `POST .../verify` checks at once.
- **The record comes back**: everything is reset.
- **The grace period is over**: the claim **lapses**. It goes back to `pending` with `lapsedAt`, and the administrators are told. Until it is verified again nobody at the domain is sent to the connection or can sign in through it, `ssoRequired` stops applying to the domain, and another organization can verify it. Memberships are suspended as described below. Accounts and links stay; people sign in with a passkey or set a password with a reset.

A claim lapses only after at least 5 missing checks and at least 2 warnings that were really sent: a server that cannot send mail never lapses a claim (it logs a warning). `CLAVIGER_SSO_DOMAIN_GRACE_DAYS` sets the grace period (at least 7); `0` turns lapsing off and keeps the warnings. This also applies to claims verified before the check existed: if their record was removed, the grace period starts at the first check after the upgrade.

The daily job asks for 8 claims at a time, 10 seconds each at most, and the organizations take turns, so a DNS server that does not answer holds up only its own organization. After 30 minutes no new claim is started; the rest comes first the next day.

### When somebody else owns the domain now

A record can be gone because the domain is. Its next owner receives its mail and can verify it for an organization of their own. What Claviger does:

- **Memberships.** The lapse suspends the active memberships with `source: "sso"` whose account has an address at the domain. The last active owner is not suspended (`meta.lastOwnerKept` in the `sso_domain_lapsed` audit entry). After the organization has verified the domain again, **people come back as they sign in**: each of those memberships becomes active at that person's next successful sign-in through the organization's connection, not all at once, because somebody else may have reset a password in the meantime. Before the role comes back, the sign-in removes what could have been left behind (next item). An administrator can reactivate somebody by hand, but that removes nothing and does not check the address, so `PATCH .../members/{member}` answers **409** with the risk until it is repeated with `confirmLapsedDomain: true` (the pages ask). Check the address, passkeys and linked accounts first. SCIM cannot reactivate such a member: `active: true` leaves them suspended until they sign in. They cannot leave by themselves either, and removing and adding them again, or editing `_orgMembers` as a superuser, skips the clean-up without a warning; a membership whose status somebody changed in between stays as it is. When every active owner has an address at a lapsed domain, the connection carries the notice `last_owner_lapsed_domain`: make somebody at another domain an owner as well.
- **Sign-in methods added during the lapse.** When a suspended person returns, the same transaction first removes the passkeys, the linked sign-in accounts (never the link used for this sign-in) and the unused staff recovery codes created since the lapse began, and the authenticator app with its backup codes if it was enrolled, or a backup code was made or used, since then. It always replaces the password, because nothing records when it was last changed, ends all older sessions and revokes the API keys. If any of this fails, the sign-in fails and the role stays away. Older passkeys, links and authenticators keep working. **Somebody who added a passkey themselves in that time must add it again.** The person gets an email that says what was removed and why, and the audit log one `sso_lapse_return` entry.
  - *The lapse began* when the TXT record was **last seen**: the last daily check that found it, or the verification. That is up to a day before `missing.since`, and at least the grace period before `lapsedAt`. For a claim verified before the daily check existed it can be the day of the verification. When the time is unknown, everything is removed.
  - **The address of the account must be at a domain that the organization has verified** at that moment: the lapsed domain again, or another one after the address was changed. An organization that moved from one domain to another and let the first one lapse does not get its people back because the provider now asserts the new address: the account still has the old one, and its next owner could reset the password. The sign-in is refused (`address_lapsed`), and the connection carries the notice `lapsed_members`. Verify the old domain again, or have a superuser change the address of each account to the new domain. Claviger does not change addresses by itself.
  - **The phone number for text message sign-in** is always removed as well, however old it is: the server notes that an account proved a number, not when the current one was proved. Where the collection cannot hold an account without a number, it stays but counts as unconfirmed: a code on it is refused until the person signs in another way and confirms it. The email and the audit entry (`meta.phone`: `removed` or `unconfirmed`) say so. The person adds or confirms the number again.
- **Single sign-on of another organization.** An existing account that is linked to a connection of one organization is not linked by its address to a connection of another one (`linked_elsewhere`), also when the first claim was released instead of lapsing. Replacing an organization's own connection is fine: its deleted connections are kept in the hidden field `_orgs.ssoRetiredConnections`.

  **The way back** when people are refused with `linked_elsewhere`:
  - *After replacing a connection that was deleted before that field existed.* The upgrade fills the field in from the audit log, or from the memberships that single sign-on gave, and somebody with a `source: "sso"` membership is let in anyway. Where neither tells, a superuser adds the old connection id (the part after `sso:` in the person's `_externalAuths` row) to the organization's `ssoRetiredConnections`, a JSON list such as `["abc123def456ghi"]`. That is one edit for everybody. Add only an id that was this organization's.
  - *When a domain really moves between two organizations of one server*, a superuser deletes the people's old `sso:...` rows from `_externalAuths`.

What Claviger **cannot** do is tell the next owner of a mailbox from the person who had it. A password reset, a passkey reset, an email code, and an OAuth2 provider that confirms the address all prove control of the address, and they still open the **account** after a lapse (while the claim is verified, `ssoRequired` refuses password and email code sign-in). The suspended memberships limit what is behind it. What is left open: memberships given by hand, by invitation or by SCIM, a last owner at the domain, and data that belongs to the account itself. A second factor helps only when it does not go through the same mailbox (TOTP or a passkey, not an email code). So when a domain is given up on purpose, change or remove the accounts with an address there first, and keep one owner with an address elsewhere.

## SSO required

`ssoRequired` on a connection makes **password and email-OTP sign-in refuse (403, `data.sso.code = "sso_required"`) the accounts whose email is at a verified domain of that connection**, in the organization user collection. The refusal is audited (`sso_password_blocked`) and counts neither as a failed attempt for the lockout nor as a sign-in.

Deliberately **not** affected, so a lost identity provider does not lock a whole domain out and people keep their strongest local factor:

- **Passkeys** (WebAuthn) still work.
- OAuth2 providers configured on the collection still work. Turn them off if the policy forbids them.
- Account recovery (password reset by email, staff-vouched recovery codes). A reset that is completed does not bring password sign-in back: the sign-in still refuses.
- Superusers are never affected (they are not in the user collection).

A connection that is **disabled** (or whose organization is archived) does not require anything: turning the connection off is the break-glass for a provider outage. Before turning `ssoRequired` on, check that you can sign in through the provider yourself, in a second session, and that the claim is verified for the right domain.

## Presets

`GET /api/orgs/{id}/sso/presets` returns these with their notes. Redirect URI everywhere: `<application URL>/api/sso/callback`.

| | Okta | Microsoft Entra ID | Google Workspace |
|---|---|---|---|
| Issuer | `https://{your-okta-domain}/oauth2/default` (the authorization server that issues the tokens) | `https://login.microsoftonline.com/{tenant-id}/v2.0` (the tenant id; `common` and `organizations` have no fixed issuer and do not work) | `https://accounts.google.com` |
| Scopes | `openid email profile groups` | `openid email profile` | `openid email profile` |
| Groups claim | `groups`: add a groups claim to the ID token on the authorization server | `groups`: add a groups claim under Token configuration. It carries group **object ids**, so the mapping keys are object ids. Users in more than 200 groups get no claim (overage): emit only the groups assigned to the application | none; `hd` (the Workspace domain) is the only useful claim |
| Verified email | sends `email_verified` | does **not** send `email_verified`: add the optional ID-token claims `email` and `xms_edov` | sends `email_verified` |
| Notes | Create an OIDC web app | Register a web app, create a client secret | OAuth client "Web application"; set the consent screen to Internal |

Any other provider with a discovery document, the authorization code flow, PKCE and asymmetric ID-token signatures works with the "Other OpenID Connect provider" preset (Keycloak, Authentik, Auth0, ...).

## SAML 2.0

The `saml` type is a SAML 2.0 **service provider**: SP-initiated Web Browser SSO, the AuthnRequest sent over HTTP-Redirect and the response received over HTTP-POST at the assertion consumer service (ACS). The XML signature and assertion checks are done by [github.com/crewjam/saml](https://github.com/crewjam/saml) v0.6.3 (with goxmldsig); Claviger writes no signature code.

### What is checked

A response is accepted only when all of this holds, otherwise the sign-in fails with `sso_error=invalid_token` and nothing is created:

- the Response or the Assertion is **signed** by a certificate from the identity provider's metadata (unsigned, or signed by another key, is refused; a signature wrapping (XSW) document is refused, because only the element the signature covers is read);
- Issuer is the identity provider's entity id; Destination and the SubjectConfirmation Recipient are the ACS URL; the Audience is the SP entity id;
- InResponseTo is the id of the AuthnRequest **this very sign-in** made (the id is derived from the flow's nonce), so a response cannot be carried to another sign-in, and IdP-initiated (unsolicited) responses are refused;
- NotBefore and NotOnOrAfter hold, with 60 seconds of clock skew, and the response is not older than the library's issue delay;
- the assertion id has **not been seen** before (an in-memory replay cache per connection; on top of that the sign-in state is single-use, so a response can only ever be posted once);
- the name id is not transient (a transient id differs at every sign-in, so no account could be linked).

### Setting it up

1. Create the connection with `type: "saml"` and a `config` (below), and claim and verify the domain as for OIDC.
2. Give the identity provider the **SP metadata** of the connection: `GET <application URL>/api/sso/{connection}/saml/metadata` (public, served even while the connection is disabled). It carries the **entity id** (default `<application URL>/api/sso/{connection}/saml/metadata`, overridable with `spEntityId`) and the **ACS URL** `<application URL>/api/sso/callback` (HTTP-POST binding; the same URL as the OIDC redirect URI).
3. Give Claviger the identity provider: pasted metadata XML (`metadataXml`), a metadata URL (`metadataUrl`) or, when there is no metadata, `idpEntityId` + `idpSsoUrl` + `idpCertificate` (PEM). Exactly one of the three. `POST /api/orgs/{id}/sso/connections/{cid}/test` fetches the URL (or parses what is stored) and reports `{ok}`.
4. Enable the connection.

`config` keys:

| Key | Meaning |
|---|---|
| `preset` | `okta`, `entra` or `google`: the default attribute names below |
| `metadataXml` / `metadataUrl` / `idpEntityId`, `idpSsoUrl`, `idpCertificate` | the identity provider (one of the three forms). The sign-on endpoint must offer the HTTP-Redirect binding |
| `spEntityId` | override of the SP entity id (what the identity provider calls "Audience" or "Identifier") |
| `emailAttribute`, `nameAttribute`, `groupsAttribute` | attribute names (the `groupsClaim` column is the fallback for the groups attribute) |
| `signRequests` | `true` signs the AuthnRequests (see [Signed requests](#signed-requests-and-certificates)) |
| `encryptedAssertions` | `true` accepts encrypted assertions (see [Encrypted assertions](#encrypted-assertions)) |
| `requireEncryptedAssertions` | `true` also refuses assertions that are not encrypted; needs `encryptedAssertions` |
| `emailAuthoritative` | `true` when the identity provider is **authoritative for the connection's verified domains** (see below) |

The metadata URL is fetched with the same client as OIDC discovery: it refuses private, loopback and link-local addresses (see [Provider URLs and the network](#provider-urls-and-the-network)), needs `https`, and is cached for ten minutes; pasting the XML needs no network at all. Metadata is not itself signature-checked: fetch it over https from the provider, or paste it, and watch for a certificate rotation (the sign-in fails with "untrusted signing certificate" until the metadata is refreshed; a URL refreshes within ten minutes, pasted XML must be replaced).

### Signed requests and certificates

`signRequests: true` signs every AuthnRequest with RSA-SHA256 (the HTTP-Redirect query signature, over `SAMLRequest`, `RelayState` and `SigAlg`). Turn it on when the identity provider asks for it; the connection test returns the notice `provider_wants_signed_requests` when its metadata does. If the key cannot be read, the sign-in fails; it never falls back to an unsigned request.

The first time `signRequests` or `encryptedAssertions` is turned on, the connection gets its own keys: one RSA 3072 pair for signing and a separate one for encryption, with self-signed certificates that are valid for 10 years. They are encrypted with the settings encryption key, and no route returns a private key. Without that key (`PB_ENCRYPTION_KEY` in the container) neither option can be turned on and no key can be made. A connection that has unencrypted keys from an earlier build keeps working and carries the notice `saml_keys_unsealed`; while the server has no key, `activate`, `reactivate` and `retire` work on them and store them unencrypted again; the daily job encrypts them once the server has a key, and they should be rotated then. If the encryption key is lost or changed, signed requests and encrypted assertions fail (`saml_keys_locked`). The certificates are in the SP metadata and at `GET .../saml/keys` (PEM, SHA-256 fingerprint, expiry). To register the certificate before signing starts, call `create` first.

**Rotation** has three steps, `POST .../saml/keys` with an `action`:

1. `rotate`: a new key is made. The metadata publishes **both** certificates; requests are still signed with the old key. Give the identity provider the new certificate (or let it refresh the metadata).
2. `activate`: requests are signed with the new key. The old signing certificate stays published after the new one, and the old key still decrypts.
   If sign-in stops working, `reactivate` goes back: requests are signed with the old key again, and the new one waits for another `activate`. With `ssoRequired` on, try a sign-in in a private window before you close your own session.
3. `retire`: the old key is deleted, and there is no way back. Do this once people sign in with the new certificate and the identity provider encrypts to it.

An identity provider that holds only one certificate needs the new one at the same moment as `activate`. Each step is audited (`sso_saml_keys`).

### Encrypted assertions

`encryptedAssertions: true` publishes an encryption certificate in the metadata and accepts encrypted assertions; plain signed ones still work. Turn it on here first, then at the identity provider. While it is off an encrypted assertion is refused. When the provider encrypts, set `requireEncryptedAssertions: true` as well: a plain assertion is then refused, even a signed one.

- Encryption does not replace the signature. The certificate is public, so anyone can encrypt: the assertion must be signed inside the encryption, or the response around it must be signed.
- Content encryption: **AES-GCM** (128, 192, 256). **AES-CBC** is accepted only when the **response** is signed, and that signature is checked before anything is decrypted; otherwise the server could be used as a padding oracle. 3DES is refused.
- Key transport: **RSA-OAEP**. RSA PKCS #1 v1.5 is refused.
- Microsoft Entra ID: set the signing option to "Sign SAML response and assertion", so that its assertions are accepted whichever AES mode it uses. Token encryption needs a paid Entra ID plan.

When a response is refused, the browser gets `invalid_token` and the audit entry says why in `meta.detail`.

### Attributes and the vouched email

The person's id is the **NameID**. The email is the `emailAttribute` value, or the NameID when that contains an `@`. Name and groups come from `nameAttribute` and `groupsAttribute` (several values for groups); every attribute is also kept in the identity's raw claims.

SAML has no `email_verified`. The sign-in goes through the same provisioning as OIDC (the email's domain must be a **verified** claim of this connection). An existing account is linked to the SAML identity by email, and an account is created already verified, **only when `emailAuthoritative` is `true`**: set it when the organization controls the identity provider and the identity provider only asserts addresses of its own domains (the usual case for a corporate Okta, Entra tenant or Workspace). Leave it `false` (the default) when the identity provider could assert an address it does not own; then an address that already has an account is refused with `email_unverified`, and new accounts are created unverified.

| | Okta | Microsoft Entra ID | Google Workspace |
|---|---|---|---|
| Create | SAML 2.0 app | Enterprise application, "Create your own", SAML | Apps > Web and mobile apps > Add custom SAML app |
| Provider side | Single sign-on URL = the ACS URL; Audience URI = the entity id; Name ID format EmailAddress, Application username Email | Identifier (Entity ID) = the entity id; Reply URL = the ACS URL; unique user identifier `user.mail` | ACS URL = the ACS URL; Entity ID = the entity id; Name ID format EMAIL, Name ID Primary email |
| Attributes | `email`, `name`, `groups` (an attribute statement per name; group attribute statement with a filter) | the claims under their long URIs: `.../claims/emailaddress`, `.../identity/claims/displayname`, `.../2008/06/identity/claims/groups` (the `entra` preset knows them). Groups are **object ids**; over 150 groups Entra sends none (overage) | add the mapped attributes `email`, `name`, and a `groups` attribute for the Google groups to send |
| Metadata | the app's Identity Provider metadata URL, or its XML | the application's **App Federation Metadata Url** (not the tenant-wide one) | download the IdP metadata XML in the console and paste it (Google has no stable public URL) |
| `preset` | `okta` | `entra` | `google` |

`GET /api/orgs/{id}/sso/presets` lists the three as `okta-saml`, `entra-saml` and `google-saml` with their notes.

A minimal Entra connection:

```json
{
  "name": "Contoso Entra", "type": "saml", "enabled": true, "jit": true,
  "defaultRole": "member",
  "roleMapping": {"3f2c...-group-object-id": "admin"},
  "config": {
    "preset": "entra",
    "metadataUrl": "https://login.microsoftonline.com/<tenant>/federationmetadata/2007-06/federationmetadata.xml?appid=<app>",
    "emailAuthoritative": true
  }
}
```

### The browser binding cookie

A SAML identity provider returns the browser with a **cross-site POST**, which a `SameSite=Lax` cookie does not ride on. So the binding cookie of a **SAML** sign-in is set `SameSite=None; Secure; HttpOnly` (so the application URL must be `https`), while the cookie of an OIDC sign-in stays `SameSite=Lax`. The weaker attribute costs nothing the flow relied on: the cookie only proves that the browser finishing the sign-in is the one that started it; the single-use state, the InResponseTo tie and the signed assertion are all still required, and the one-time exchange code is useless without the cookie. Tests prove that a different browser, even with a valid response and state, gets `other_browser`.

## Provider URLs and the network

The server fetches the provider's discovery document, keys and token endpoint (and a SAML connection's metadata URL), and an organization administrator supplies the URL. So the fetches must not become a way into the internal network: the HTTP client **refuses to connect to loopback, private, link-local (including the cloud metadata address), CGNAT and other reserved addresses**, checked on the address actually dialed (so a name that resolves or rebinds to one is refused), follows at most 3 redirects, and the issuer and every endpoint in the discovery document must be `https`. For an on-premises provider on a private address, or a development setup over plain `http` on loopback, set `CLAVIGER_SSO_ALLOW_PRIVATE_NETWORKS=true` (an operator decision, not an organization one).

## Audit

Besides the ordinary record-change entries of `_ssoConnections` and `_ssoDomains` (the secret is redacted):

| Action | When |
|---|---|
| `sso_domain_verify` | a claim became verified |
| `sso_domain_missing`, `sso_domain_warned`, `sso_domain_restored`, `sso_domain_lapsed` | the TXT record of a verified claim is gone, the administrators were warned, it came back, the grace period ended |
| `sso_lapse_return` | somebody whose membership a lapse had suspended came back (`meta`: `since`, and how many `passkeys`, `links`, `totp` and `recoveryCodes` were removed, and `phone`) |
| `sso_saml_keys` | the keys of a SAML connection changed (`meta.op`) |
| `sso_groups_withheld` | the role mapping was not applied because the provider withheld the groups (`meta.groups`: `overage` or `unsupported`) |
| `sso_login` | a sign-in completed (`meta`: org, connection, created, linked, groups) |
| `sso_login_failed` | a refused or failed sign-in (`meta.reason` is the code, `meta.detail` the reason) |
| `sso_jit_create` | an account was created at sign-in |
| `sso_link` | an existing account was linked by verified email |
| `sso_role_sync` | an SSO member's role changed (`meta.from`, `meta.to`) |
| `sso_password_blocked` | a password or OTP sign-in was refused because SSO is required |

`_ssoFlows` is not audited (ephemeral rows).

## Adding a connection type

The engine is in package `sso`; a connection type implements `sso.Provider` (`sso/sso.go`) and registers itself:

```go
type Provider interface {
    Type() string                                                    // the value of _ssoConnections.type
    Validate(c *Connection) error                                    // no network
    Begin(ctx context.Context, c *Connection, in BeginInput) (*BeginOutput, error)
    Complete(ctx context.Context, c *Connection, in CompleteInput) (*Identity, error)
}
```

- `Begin` returns the URL to send the browser to. `BeginInput` carries the callback URL, the `State` (use it as the SAML `RelayState`), a nonce, a PKCE verifier and a login hint.
- `Complete` verifies what came back (`CompleteInput.Query` for a redirect, `CompleteInput.Form` for a POST such as a SAML assertion consumer; the callback route accepts `GET` and `POST`, and reads the state from `state` or `RelayState`) and returns an `Identity` (subject, email, whether the provider vouches for it, name, groups, raw claims).
- Everything else is shared: the state and the browser binding, domain routing, `ssoRequired`, account linking, JIT, role mapping, the one-time exchange code, audit.
- Type-specific settings that need no column (IdP metadata, entity id, certificates) go in `Connection.Config` (the `config` JSON field); nothing about the collections changes. The `type` select already accepts `saml`.
- A SAML ACS is a **cross-site POST**, which a `SameSite=Lax` cookie does not ride on, so `ssoStart` sets the binding cookie `SameSite=None; Secure` for a `saml` connection (`ssoSetBind` in `apis/sso.go`) and leaves OIDC at Lax. A new type that returns the browser by cross-site POST must be added to that check.

## Limits

- SAML: SP-initiated only (no IdP-initiated responses), HTTP-Redirect AuthnRequest and HTTP-POST response only (no artifact or SOAP binding). IdP-initiated sign-in and single logout are left out on purpose (below).
- The SAML assertion replay cache is in memory (per process, cleared on restart): the single-use sign-in state and the InResponseTo tie cover the restart case. A multi-replica deployment (PostgreSQL) shares the state through the database, so a replay would also have to match a live flow.
- IdP metadata is not signature-verified, and a metadata URL is fetched at most every ten minutes.
- The admin UI (Organizations, the "Single sign-on" section of an organization) is for superusers; organization owners and admins use the routes above.
- The provider's groups are read from the ID token only (no userinfo or Graph lookup), so groups that Entra ID or Google withhold are detected, not fetched.
- One connection per domain; an organization can hold several connections for different domains.
- Sign-out at the provider (single logout) is not propagated.

### Why there is no IdP-initiated sign-in

An IdP-initiated (unsolicited) response answers no request of ours. The two checks that tie a response to this browser and this sign-in, InResponseTo and the binding cookie, cannot be made. Anyone who gets hold of a valid response can post it from their own browser or make a victim's browser post it (login CSRF: the victim works in the attacker's account). What is left is the replay cache and the short validity. Recommendation: do not build it. The tile in the identity provider's portal should open `<application URL>/api/sso/start?connection=<id>&returnTo=<path>`, which starts an ordinary sign-in and needs no extra click when the person has a session at the provider (Okta: a bookmark app; Entra ID: the Sign on URL of the application).

### Why there is no single logout

SAML single logout sends the browser through every application in turn. One that does not answer, or a blocked cookie, stops the chain, and the person believes they are signed out everywhere when they are not. It also needs signed logout messages, the provider's session index stored with each session, and an endpoint that ends sessions on the word of an outside party; a mistake there signs people out at will. Recommendation: do not build it on its own. Decide it together with "sign out everywhere"; if a provider-driven sign-out is needed, start with OpenID Connect back-channel logout (a signed server-to-server message that depends on no browser). Until then, suspending the member or shortening the session lifetime limits a session that outlives the provider's.
