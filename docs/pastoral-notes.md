# Pastoral notes and break-glass access

Prayer requests and pastoral care notes are the most sensitive data a congregation holds. Claviger gives them a **template collection** with locked rules, an **audit entry for every read of a sealed note**, and **break-glass access**: time-boxed, two-person, always announced to the people it concerns.

This guide is for operators and developers. The design is in `docs/specs/80-88-congregations.md`, section 8. It builds on organizations (`docs/orgs.md`), field encryption (`docs/field-encryption.md`) and the audit log.

## Sacramental confession is not stored here

**The seal of confession must not be stored in Claviger, in a note, a prayer request, a comment or anywhere else.** Sacramental confession is outside the product. Do not create a note type for it, do not paste what was said in confession into a note, and do not use break-glass to reach anything of the kind. Train note authors accordingly. The template's `body` field is for pastoral care and prayer requests, which are a different thing.

Claviger does not decide clergy-penitent privilege, counselor privilege or mandatory reporting. Those differ by country and state, and a deployment needs a lawyer for each. Break-glass supports a reporting duty; it does not decide one.

## Set up

```
POST /api/pastoral   {"name": "pastoral_notes", "orgs": ["<org id or slug>"]}      # superuser
```

This creates the collection (the name defaults to `pastoral_notes`) with the locked rules below, registers it in the data map, and creates the four tags in each listed org. A tag is an ordinary org tag (`docs/orgs.md`); an org owner can also create them by hand.

| Tag | Meaning |
|---|---|
| `clergy` | Reads notes of visibility `clergy`. |
| `care-team` | Reads notes of visibility `care`. |
| `breakglass` | May ask for, and approve, emergency access. Give it to few people. |
| `moderator` | May archive a note (and change nothing else). |

Fields: `org`, `author`, `subject` (optional, the person the note is about), `visibility` (`private`, `clergy`, `care`, `congregation`), `sealed`, `vault` (the note is encrypted in its author's browser: [The author vault](#the-author-vault)), `kind` (`care` or `prayer`), `body` (an `encryptedText` field), `expiresAt` (optional), `archived`, `archivedAt` (set by the server).

The `body` encryption needs a key (`CLAVIGER_KEK` and friends, `docs/field-encryption.md`). The app refuses to start without one when an encrypted field exists. So `POST /api/pastoral` refuses (400) until a key is configured.

### The rules are locked

The route refuses to apply any rule that differs from the locked one, except `null` (superusers only, which is stricter). To apply another rule you must say so on purpose: `{"rules": {"listRule": "..."}, "allowLooseRules": true}`. Never apply the org presets (`/api/orgs/rule-templates`) or the ancestor presets of the hierarchy (#84) to this collection: **a parish's owner or admin gets no automatic read right, and a diocese does not read parish pastoral care.**

| Action | Who |
|---|---|
| Create | Any active member of the org, as author. |
| Update | The author. Nobody else changes the text or widens the visibility. A `moderator` may set `archived = true` and nothing else. |
| Delete | The author. |
| Read | See the table below. |

## Who can read a note

| Reader | Sees the text? | Why |
|---|---|---|
| The author | Yes | Rule `author = me`. |
| A member, note `congregation` | Yes | Any active member of the org (not sealed, not archived). |
| A `care-team` member, note `care` | Yes | The tag, on the same membership row as the member rule. |
| A `clergy` member, note `clergy` | Yes | Same. |
| Anyone, note `private` or `sealed` | No | Author only. The tags do not help. |
| Org owner or admin | **No**, until break-glass | There is no owner or admin clause. Verified by tests. |
| An admin of a parent org | No | Pastoral notes get no ancestor or oversight preset. |
| A break-glass grantee | Yes, while the grant is live | The grant clause. Every read is logged. |
| A superuser (the instance operator) | **Yes** | Superusers bypass rules, and the server holds the key. Their reads of sealed notes are logged too. |
| Someone with only a database file or a backup | No | Field encryption: ciphertext only. |
| Someone with a backup and the key | Yes | Key control. |

Field encryption gives **protection at rest**, not protection from the operator. "Unreadable to admins" means org admins, and the rules deliver that. For the operator the controls are the read audit, a key held outside the server (Azure Key Vault source) and policy. An opt-in author vault (the note is encrypted in the author's browser, so the server cannot read it) covers the operator for `private` and `sealed` notes: see [The author vault](#the-author-vault). The design spike is [docs/spikes/86-6-owner-key-vault.md](spikes/86-6-owner-key-vault.md).

An archived note leaves everyone but the author. Realtime subscriptions never deliver a sealed note to anyone but its author; fetch it through the records API, where the read is logged.

## Expiring prayer requests

A note with `kind = "prayer"` that is created without an `expiresAt` gets one: **90 days** from now, or the org's `prayerExpiryDays` (a whole number from 7 to 730, in the org `settings`). The author can set any date at creation. A care note (`kind` `care` or empty) does not expire unless the author gives it a date.

The expiry is run by the retention job (`docs/retention.md`), with two policies on the pastoral collection:

1. `archive` with basis `expiresAt` and a period of 0: at expiry the note gets `archived = true`. The locked read rule then hides it from everyone but the author. `archivedAt` is stamped by the server (nobody can set it) and starts the archive period.
2. `delete` with basis `archivedAt` and filter `archived = true`, after the archive period you choose (30 days is a sensible start).

No policy ships enabled. A note held back from a person's export (an open `_pastoralHolds` row) is skipped by both, and so is a note under a legal hold. The archive and the delete are not audited one by one; each run writes one `gdpr_retention_run` entry with counts.

**The author can renew.** `POST /api/pastoral/{collection}/{id}/renew` with `{"days": 30}` (optional: the default is the org's) gives the note a new `expiresAt` and brings it back from the archive, until the archive period ends. Only the author can, as an active member of the org: not a moderator, not an org owner, not a superuser (all get 404). It writes the audit entry `pastoral_renew` (`orgId`, `noteId`, `collection`, `expiresAt`, `days`).

Collections made before this change get the `kind` and `archivedAt` fields from a migration, and the new moderator limit in their update rule when the rule still has the old locked text.

## Break-glass

Break-glass is for an emergency, such as a person at risk when the author cannot be reached. It is **always two people** and **never silent**.

1. **Ask.** A holder of the `breakglass` tag in the note's org calls `POST /api/breakglass` with `collection`, `recordId`, `reason` (at least 20 characters), `basis` (`safety`, `legal`, `owner_unavailable`, `other`) and optionally `hours`. It needs a fresh passkey. This only records a request; it opens nothing. A request waits 24 hours for a decision.
2. **Approve.** A **different** holder of the tag calls `POST /api/breakglass/{id}/approve`, also with a fresh passkey. Approving your own request is refused. A superuser can neither ask nor approve.
3. **Tell.** Before the grant opens, Claviger emails the note's author and the org owners with the reason, the person who asked, the approver and the expiry. If the author has no usable address, the other holders of the tag are told as well. **This notice cannot be turned off, and there is no deferred or silent mode.** If nobody can be reached, the grant is not given (HTTP 503).
4. **Read.** The grantee reads the note through the normal records API. Every read is logged and counted.
5. **End.** The grant ends by the clock, or earlier when the org owner, the note's author or the grantee calls `POST /api/breakglass/{id}/revoke`. It is also revoked at once when the grantee is suspended or removed from the org.

**Length.** A grant lasts at most **24 hours**. An org can shorten it with the `breakglassHours` key of its settings (1 to 24). A larger value is ignored: an org can never lengthen it.

**Reasons are sensitive.** They sit in the grant and in the audit entry. `GET /api/breakglass?org=<id>` shows reasons to org owners (and each person their own); holders of the tag see the list without them. Webhook payloads never carry the reason.

### Audit

| Action | When | `meta` |
|---|---|---|
| `breakglass_request` | A request is made. | `orgId`, `noteId`, `collection`, `grantId`, `grantee`, `reason`, `basis`, `hours` |
| `breakglass_open` | The second person approves. | the same, plus `expires`, `approvedBy`, `notified` |
| `breakglass_revoke` | A grant is revoked. | the same, plus `revokedBy`, `cause` (`manual` or `membership_ended`) |
| `read` | Someone other than the author reads a **sealed** note (one entry per request). | `collection`, `recordIds`, `orgIds`, `grantId`, `grantIds`; `superuser: true` when it is a superuser; `vault: true, fetched: true` when a vault note's ciphertext was fetched |

Each `breakglass_*` entry is also a webhook event (`breakglass.request`, `breakglass.open`, `breakglass.revoke`; filter with `_breakGlass:breakglass_open`), without the reason. The records of `_breakGlass` are not audited as record changes; the explicit entries describe each step once.

The `read` entry is written before the response, so a failure to log stops the read. Reads through the records API are covered (view and list). Reads that go around it (raw SQL, Go code on the app) are not.

## A note about a person and their data export

A note whose `subject` is a person is **not** put in that person's automatic data export, because it can describe other people. The export records it in `_pastoralHolds` as **held for review** and says only how many are held (the manifest key `held`). An **owner of the note's org** reviews and decides:

```
GET  /api/gdpr/pastoral-holds?org=<id>[&state=held]    # owner of the org
GET  /api/gdpr/pastoral-holds/{id}                     # the hold with the note; a logged read
POST /api/gdpr/pastoral-holds/{id}/release   {"note": "..."}   # included in the person's NEXT export
POST /api/gdpr/pastoral-holds/{id}/withhold  {"note": "reason"}  # the reason is required
```

Each step is audited (`pastoral_hold`, `read`, `pastoral_release`, `pastoral_withhold`). A superuser does not decide this and neither does an org admin; it is the owner's call. Whether, and when, a church must give a person their pastoral notes is a legal question: see the items for a lawyer in the spec, section 12.

## The author vault

The vault is an **opt-in** mode in which a note is encrypted in its author's browser and the server cannot read it. It is off for every org until it is turned on, and nothing changes for anyone who does not use it. This is stage 2 of the design in [docs/spikes/86-6-owner-key-vault.md](spikes/86-6-owner-key-vault.md) (Design A, author-held keys).

### What it defends, and what it does not

**The vault defends against the host reading stored notes, a stolen backup and a database dump; it does not defend against a host that changes the page's code.**

The page that does the encrypting is delivered by the same server you may not trust (threat T4 in the spike). A host that ships a changed vault page could send the text or the keys to itself. A signed native client, which would close that gap, is not built. Say this plainly to the people who use the vault.

| Who | Reads a vault note? |
|---|---|
| The author, with the vault unlocked | Yes |
| The server, a superuser, an operator reading the database | **No**: ciphertext and wrapped keys only. They still see that a note exists, who wrote it, who it is about, when, and roughly how long it is |
| Someone with a backup, with or without the field-encryption key (`CLAVIGER_KEK`) | No: the key is not the server's to give |
| An org owner or admin, a `breakglass` holder, a parent org | No. **Break-glass is disabled for vault notes** |
| A host that changes the page's code | Yes, if it chooses to. This is the T4 limit above |

### Turning it on

Set `pastoralVault` to `true` in the org's `settings` (a superuser edit of the `_orgs` record, like the other org settings, `docs/orgs.md`). Anything but the boolean `true` is off, and a value that is not a boolean is refused.

```
PATCH /api/collections/_orgs/records/<org id>   {"settings": {"pastoralVault": true}}    # superuser
```

The migration that ships this adds the `vault` field to existing pastoral notes collections (the template has it) and creates the system collection `_pastoralVaultKeys` (every rule null: it is reached only through `/api/pastoral-vault`). Turning the setting off again stops new enrollments, replacing slots and new vault notes. It does **not** lock anyone out: people who already have a vault can still read their status and their notes, so their text is not stranded.

### Which notes

Only `private` and `sealed` notes can be vault notes: a note with `vault = true` must have visibility `private` or `sealed = true`, and the server then keeps it `sealed = true`. Notes of the other levels (`clergy`, `care`, `congregation`) keep today's behaviour. The `vault` flag and the visibility of a note never change afterwards; a note that should leave the vault is re-encrypted by its author in the browser and written as a new, ordinary note.

### The scheme

Web Crypto only, in the browser (`apis/orgs_pages/vaultcrypto.js`). No third-party library, no primitive of our own.

| Piece | What it is |
|---|---|
| Vault key (VK) | 32 random bytes from `crypto.getRandomValues`, made when the person enrolls. One per person and org |
| Recovery key (RK) | 20 random bytes plus a 2-byte check (the first 2 bytes of SHA-256 of the 20), written as 36 Crockford base32 characters in 9 groups of 4. Shown once, to print or copy. A typing mistake is caught by the check before any decryption is tried |
| Slot | The VK sealed with **AES-256-GCM** under a key made by **HKDF-SHA-256** (input: the RK, or the 32-byte WebAuthn PRF output; salt: 16 random bytes stored in the slot; info: `claviger/vault/v1\|slot-key\|recovery` or `...\|prf`). Associated data: `claviger/vault/v1\|slot\|<kind>\|<org id>\|<user id>\|<credential id for prf, else empty>`. Stored as `salt.iv.ciphertext`, base64url, 16 + 12 + 48 bytes |
| PRF input | The WebAuthn `prf` extension, `eval.first` = the UTF-8 bytes of `claviger/vault/v1\|prf\|<org id>`, with user verification required. One credential, one PRF output |
| Content key (CEK) | 32 random bytes **per save of a note** |
| Note body | The note text (UTF-8) sealed with **AES-256-GCM** under the CEK, a fresh 12-byte IV, associated data `claviger/vault/v1\|note\|<collection id>\|<note id>\|<key id>` |
| Wrapped CEK | The CEK sealed with AES-256-GCM under the VK, a fresh 12-byte IV, associated data `claviger/vault/v1\|cek\|<collection id>\|<note id>\|<key id>`. Binding the ids means an envelope copied into another note does not open |
| Envelope (the `body` of a vault note) | `clv1.<key id>.<wrap IV>.<wrapped CEK>.<IV>.<ciphertext>`, base64url without padding, the key id being the id of the author's `_pastoralVaultKeys` row |

The note id is chosen by the page (15 characters, `a-z0-9`) so that it can be bound into the ciphertext before the note exists. The AES-GCM tag is the last 16 bytes of each ciphertext. There is no padding: the server sees the length of the note, as the spike says.

**What the server receives:** the two slots (`recoveryWrap`, optionally `prfWrap` with the id of its passkey), and envelopes. **What it never receives:** the note text, the CEK, the VK, the PRF output, or the recovery key. All derivation and decryption run in the browser; the vault key lives in memory only while the vault is unlocked, and the page locks it after 5 minutes without activity.

**What the encryption does not bind.** The associated data names the collection, the note id and the key id, so an envelope cannot be moved into another note. It does **not** bind the note's `subject`, `kind`, created time or author, or its `archived` and `expiresAt` values. Those are plain fields the server controls, so a server (or an operator with database access) could relabel a note, point it at another subject or change its kind, and the ciphertext would still open. **Rollback is not detected either:** the server can put back an older ciphertext of the same note (or a deleted note's envelope under the same id) and the author's page opens it as if it were current, because nothing in the envelope carries a version or a counter. Treat the vault as protecting what a note *says* from the server, not who or what it is labelled as.

**What the server checks.** It cannot tell ciphertext from noise, but a vault note must be a well-formed `clv1` envelope: the right prefix and number of parts, a key id that is the author's own key row in that org, a 12-byte IV, a 48-byte wrapped CEK, and a ciphertext longer than a bare tag that does not look like text. Anything else is refused with a 400 naming `body`, so a client cannot store plaintext as a vault note. The `body` is an `encryptedText` field, so the server also seals the envelope with the field-encryption key; and, as for every `encryptedText` field, a filter, sort or rule on `body` is refused.

### Setting up, and the recovery key

On `/pastoral-vault/<org slug>` a person signs in, and the page:

1. makes a recovery key and shows it, with a Print button;
2. asks them to **type it back**, and proves it works before going on: it seals the new vault key under the typed key and opens it again. Setup cannot finish before this passes;
3. offers to add a passkey as a second unlock (optional);
4. sends the slots to `PUT /api/pastoral-vault`, which needs a **fresh passkey** check (the page runs the step-up prompt when the server asks).

The write is a compare-and-swap, checked in the same transaction as the write. An enroll is refused with **409** when the person already has a vault; a replace (a new recovery key, or adding a passkey) must carry the `version` it was made against and is refused with 409 when the row has changed since (another tab or device). Without that, a second tab still on the enroll screen would replace the vault key and strand every note written by the first. On a 409 nothing is written; the page wipes what it holds, reloads the state and says so.

> **Lose both and the note is gone.** If the recovery key and the passkey unlock are both lost, the vault notes can never be read again. Nobody can restore them: not the church, not the server operator, not a superuser. Keep the recovery key somewhere safe, away from the device, ideally in two places. The page says this before it shows the key.

The recovery key is also what makes the vault survive a lost device, a lost passkey and staff-vouched recovery. A person can make a **new recovery key** from the vault page while it is unlocked. **That does not revoke the old one.** A re-key seals the *same* vault key again under the new recovery key; the vault key and every note envelope are unchanged. Anyone who holds the old printed key and an old copy of the row (a backup or a replica) can still open every note, past and future. The server's current row no longer accepts the old key, which protects only against someone who has no old copy. Destroy the old printed key. Rotating the vault key itself (so an old key opens nothing new) is stage 4 and is not built. The page says this next to the re-key button.

### Unlocking, and passkey (PRF) support

The page unlocks with the recovery key, or with a passkey that supports the WebAuthn **PRF** extension. Each passkey unlock is one user-verification prompt.

The page feature-detects PRF (`PublicKeyCredential.getClientCapabilities` where the browser has it; otherwise it tries) and says so when the browser or authenticator lacks it: "This browser or passkey does not support unlocking with a passkey (WebAuthn PRF). The recovery key still works." A person whose browser has no PRF can use the vault with the recovery key alone. A passkey made earlier on a hardware key may not have PRF enabled; the page offers to make a new passkey with PRF requested at creation. **A browser and device support matrix has not been measured**: do not promise "works with any passkey" (spike, "WebAuthn PRF"). Whether a synced passkey keeps the same PRF output on every device depends on the passkey provider.

### Staff-vouched recovery

Recovery (`docs/recovery.md`) removes the person's old passkeys and gives them a new one. It does **not** touch the vault: the `_pastoralVaultKeys` row stays. The passkey that held the PRF slot is gone, so that slot is dead: `GET /api/pastoral-vault` then reports `prfCredentialPresent: false`, and the page says so. The person unlocks with the **recovery key**, then adds a passkey again (the page re-wraps the vault key under the new passkey's PRF output). The new passkey cannot open the vault by itself: it never had the old one's PRF secret. A person who recovers and has lost the recovery key too has lost the vault.

### Break-glass is disabled

A break-glass request for a vault note is refused with 409 and the message "Break-glass access is disabled for vault notes ...". The server cannot decrypt the note, so a grant would open nothing and only pretend to protect it. Escrow, which would let two holders open a vault note in an emergency, is **stage 3 of the spike and is not built**. The vault page says plainly that break-glass is off for these notes.

### Audit

A fetch of a vault note's ciphertext by anyone but the author (a superuser is the only one the rules let through) writes the usual `read` entry with `vault: true` and `fetched: true`. The server cannot know that anyone **decrypted** it, so the entry says only "fetched". The author's own reads are not logged, as for any note of the author. Enrollment and replacement of the slots write `pastoral_vault_enroll` and `pastoral_vault_replace` (`orgId`, `keyId`, `prfSlot`; never key material).

A write to `_pastoralVaultKeys` that does **not** come through the vault route (a superuser editing or deleting a row in the records API, an erasure, an org delete that cascades) writes `pastoral_vault_direct_create`, `pastoral_vault_direct_update` or `pastoral_vault_direct_delete` (`orgId`, `keyId`; for an update also `changed`, the names of the slots that changed). Never a slot, and never the user id, so the entry that records an erasure does not name the erased person. The write is audited, not refused, so erasure and cascades keep working.

### Data export

A note about a person is held for review ([above](#a-note-about-a-person-and-their-data-export)). For a vault note the server cannot put the text in a file. The owner's review (`GET /api/gdpr/pastoral-holds/{id}`) says `vault: true` and why; if the owner **releases** it, the person's next export carries the **ciphertext** (`body` starts with `clv1.`, `vault` is `true`). To give a person the text, the author opens the note on the vault page and shares it. The author's own data export carries the ciphertext too. This is the simpler of the two options in the spike (ciphertext plus instructions, not a browser export path); a browser path that decrypts into the export is not built.

### What stops working on the server

| Feature | With a vault note |
|---|---|
| Search, filter or sort on `body` | Refused (as for every `encryptedText` field) |
| Anything that reads the text on the server (reports, mail, webhooks) | Cannot. Webhook payloads already leave the body out |
| Break-glass | Refused ([Break-glass](#break-glass)) |
| Admin recovery of a lost note | Impossible: the point and the cost |
| Moving a note to a wider visibility, or out of the vault | Refused; the author writes a new note |
| Export of the text | Ciphertext only ([Data export](#data-export)) |
| Reads in the audit log | "Fetched", never "decrypted" |
| Rules, visibility, expiry, archive, retention, legal hold, erasure, backups | Work: they use metadata and the row |

Erasing a person's account deletes their `_pastoralVaultKeys` row (`docs/erasure.md`); their vault notes then stay encrypted for good. The field-key rotation (`keys rotate`) does not touch the vault.

### Not built

- **Escrow and break-glass for vault notes** (spike stage 3: a per-org escrow key split among holders, threshold decryption). Until then a vault note cannot be opened in an emergency by anyone but its author.
- Key rotation and holder changes (stage 4), sharing a vault note with anyone, and a signed client that would close the T4 limit.
- The browser and device matrix for PRF, padding of note lengths, and a decrypting export path.
- Several vaults per person in an org, or moving a vault between orgs.

### Routes

```
GET /api/pastoral-vault?org=<id|slug>    the caller's own wrapped keys, key id, `version`, collection, the ids of the caller's own passkeys (`credentialIds`) and whether the PRF passkey still exists; 404 when the org has not opted in and the caller has no vault
PUT /api/pastoral-vault                  {org, recoveryWrap, prfWrap?, prfCredentialId?, expect?}; enroll (no `expect`; 409 when a row exists) or replace (`expect` = the `version` of the status the page last read; 409 when it is stale) the caller's own slots; a fresh passkey; 201 the first time, 200 after
GET /pastoral-vault/<org slug>           the hosted vault page
```

Nobody can address another person's row, API keys are refused, and a superuser has no vault. A vault note is written through the ordinary records API (`vault: true`, an `id` chosen by the page, `body` the envelope): the create and update rules are unchanged, and the checks above are hooks.

## For a lawyer

Review before you rely on this: whether a host that cannot produce plaintext (the vault) changes a reporting duty or a legal request, the default retention of pastoral notes, the break-glass bases, the contents of the notice, and what the export may hold back, in your jurisdiction.
