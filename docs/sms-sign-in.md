# Sign in with a code sent by text message

An auth collection can let people sign in with a one-time code texted to their phone, on the API and on the hosted
OpenID Connect sign-in page. With sign-up on, a number with no account gets one when its code is used. The texts go
through the SMS provider of the deployment (Settings > SMS, [sms.md](sms.md)): Twilio or the generic webhook.

It is off by default and switched on per collection, so on an instance shared by several applications each one
decides for its own collection.

## Configure

Admin UI: the collection, **Options**, **Text message code (SMS)**. Or the collection API, option `smsOtp`:

| Field | Meaning |
| --- | --- |
| `enabled` | The switch. |
| `phoneField` | A text field holding the number in E.164 (`+14155550123`). It must have a **unique index**: the number finds the account. |
| `verifiedField` | **Required** bool field (a save without it is refused with `validation_sms_otp_verified_field`): without it the first-proof account takeover, see [Account pre-hijacking](#account-pre-hijacking), cannot tell a proved account from a pre-created one. A code sign-in sets it; a change of the number clears it, unless the saver has manage access and sets it on purpose in the same save; a client without manage access cannot write the flag at all. It is the `phone_number_verified` claim. |
| `allowedRegions` | ISO 3166 codes a code may be sent to, for example `["US"]`. Required. Within +1, US, CA and the Caribbean regions are told apart by area code, and toll-free, premium (900) and other service numbers belong to no region, so they are never allowed. This is the defence against SMS pumping (toll fraud). |
| `signUp` | A number with no account creates one when its code is used: the number, the verified flag, no email, a random password nobody knows. It bypasses the collection's create rule; turning it on is the decision. The email field must not be required. |
| `length` | Digits of a code, 4 to 10 (default 6). |
| `duration` | Lifetime of a code in seconds, 60 to 1800 (default 300). |
| `template` | The message, with `{OTP}` (required) and `{APP_NAME}`. Default: `{OTP} is your {APP_NAME} sign-in code.` |
| `maxSendsPerIpHour`, `maxSendsPerHour` | Optional send budgets per client address and per collection, per hour. Default 200 and 1000; `-1` turns a cap off (see Limits). |
| `senderName` | Optional. The name the texts come from (the brand registered with your provider). The hosted sign-in page always shows a consent line under the phone field with this name, or the app name when empty (see [Opt-in consent](#opt-in-consent)). |
| `domainBound` | Optional, on by default. Set it to `false` to leave the last line `@<host> #<code>` out of the text (see the note below the options). Over the API, send `true` (or `null`) to turn the line back on: leaving the key out of an update keeps the stored value. |
| `termsUrl`, `privacyUrl` | Optional absolute `https` URLs (`http` only for `localhost`, `127.0.0.1` and `::1`, for local development). When set, "Terms" and "Privacy Policy" links open in a new tab after the consent line. Other schemes (`javascript:`, `data:`, relative paths), plain `http` on other hosts and URLs with credentials are refused. |

```json
"smsOtp": {
  "enabled": true,
  "phoneField": "phone",
  "verifiedField": "phoneVerified",
  "allowedRegions": ["US"],
  "signUp": true
}
```

A collection whose only sign-in method is this one is valid. Combine it with MFA like any other method.

## Create an SMS-only collection over the API

One `POST /api/collections` call is enough; no create-then-PATCH sequence is needed. The call must carry, together:

- `smsOtp` enabled (with `signUp` if numbers may create accounts), its `phoneField` and `verifiedField` in `fields`,
  and a unique index on the phone field;
- `passwordAuth.enabled: false` (the new collection has no other sign-in method, which is allowed because
  `smsOtp` is one);
- the system `email` field **listed in `fields` with `required: false`**.

```json
{
  "name": "members",
  "type": "auth",
  "fields": [
    { "type": "email", "name": "email", "required": false },
    { "type": "text", "name": "phone" },
    { "type": "bool", "name": "phoneVerified" }
  ],
  "indexes": ["CREATE UNIQUE INDEX `idx_members_phone` ON `members` (`phone`)"],
  "passwordAuth": { "enabled": false },
  "smsOtp": {
    "enabled": true,
    "phoneField": "phone",
    "verifiedField": "phoneVerified",
    "allowedRegions": ["US"],
    "signUp": true
  }
}
```

The email field must be listed. The `fields` you send replace the scaffold's, and a missing system email field is
then re-created as **required** before validation runs, so a body without it fails with
`smsOtp.signUp: validation_sms_otp_signup_email`. A listed email field keeps your `required: false` (the system
defaults only force `system: true` and `hidden: false`). The earlier create-then-PATCH order (#180) is not needed.

## API

```
POST /api/collections/{collection}/request-sms-otp   {"phone": "+14155550123"}  -> {"otpId": "..."}
POST /api/collections/{collection}/auth-with-sms-otp {"otpId": "...", "code": "123456"} -> the auth response
```

- **The number** may be E.164 or national; a national number is read in the first allowed region. A number that
  cannot be read is `400` with `data.phone.code == "validation_invalid_phone"`; one outside the allowed regions is
  `validation_sms_otp_region`.
- **The same answer for every number.** An unknown number (with sign-up off), a banned account, or any number once the collection's hourly
  budget is spent gets an `otpId` and no text, so the endpoint does not tell who has an account.
- **One live code per number.** A new request replaces the previous code.
- **Limits.** Per number, whatever the client address: 3 codes per 15 minutes and 10 per day (`429` beyond). Every
  send costs money, so two more budgets always apply (not tied to the optional rate limit settings): per client
  address, 200 code requests per hour, and per collection, 1000 texts per hour (`429` beyond for the per-address budget; once the collection budget is spent the answer is the
  usual `200` with no text, so it does not tell which numbers have an account; superusers are exempt).
  Tune them with the collection options `maxSendsPerIpHour` and `maxSendsPerHour` (`0` or unset is the default, `-1`
  turns that cap off). A venue where many bidders share one wifi address needs a higher `maxSendsPerIpHour`; when
  the collection cap is hit, nobody gets a text until the hour moves on (and nobody is told), so size it above your busiest hour. The
  per-address and per-number budgets count requests, so the answer never tells whether a number has an account. The
  collection budget counts only texts that are queued (a request refused by another limit, or for a number that
  gets no text, does not use it). The
  per-address `requestOTP` / `authWithOTP` rate limit rules apply as for email OTP. Five wrong codes end a code: a guess takes one of the five with one atomic database update before the code is compared, so guesses that arrive together cannot exceed the cap.
  The CAPTCHA action `otp_request` (Settings, CAPTCHA, #91) covers the request.
- **Collections stored without a verified field** (saved before it was required) keep working, and the server logs a
  warning naming each of them at every start. Their code sign-in does not take pre-created accounts back. Add a bool
  field and set `verifiedField`.
- **Pre-created accounts.** The first code that proves a number (the `verifiedField` was false) also refreshes the
  account's token key, so the account is taken back from whoever created it with that number before its owner did: see
  [Account pre-hijacking](#account-pre-hijacking).
- **Single use.** A used code is deleted before the sign-in completes. A code for a number that changed after it was
  sent is refused.
- **No sender configured** is `503`.
- The session auth method is `sms`.

The message ends with a line `@<host> #<code>` when the application URL is `https`, so phones offer the code for
autofill on that site only (Web OTP on Android, domain-bound codes on iOS). The hosted page uses it. Some US carriers
filter a text that carries a host name, even on a registered campaign (Twilio error 30007, "Carrier violation"). If your
codes are undelivered with that error and plain texts arrive, set `domainBound` to `false`: the text is then only the
message, the code is typed in, and the autofill offer is lost.

Codes are kept in the `_smsOtps` system collection (superusers only): the number, a hash of the code bound to the
collection and the number, the attempt count and the expiry. Rows live minutes.

## Opt-in consent

US carriers (A2P 10DLC campaign review) expect the step where a person gives their number to show the consent
wording and links to your terms and privacy policy right at the phone field. The hosted sign-in page always shows the
consent line whenever the text-code step is shown; the options `senderName`, `termsUrl` and `privacyUrl` shape it.

The line reads: "By entering your number and tapping *Text me a code*, you agree to get a one-time sign-in code by
text from *sender*. One text per request. Msg & data rates may apply. Reply STOP to opt out, HELP for help." The sender is
`senderName` (surrounding spaces are trimmed, a name of only spaces is refused) and falls back to the application name from
Settings, the same name the default message signs texts with. It is localized like the rest of the page. The Terms
and Privacy Policy links follow the line only when `termsUrl` and `privacyUrl` are set; they must be `https` (`http`
is accepted for `localhost`, `127.0.0.1` and `::1` only) and carry no credentials. The values are also in the
`smsOtp` object of `auth-methods` (`senderName` is already filled with the fallback), so your own sign-in screen can
show the same wording.

## OpenID Connect

- **The hosted sign-in page** shows a number field and "Text me a code" when the client's collection has the option
  on. A `login_hint` that looks like a phone number fills it in. It also shows the opt-in
  consent line under the field, and the Terms and Privacy links when set.
- **Scope `phone`** (the client must list it in its `scopes`) adds `phone_number` (E.164) and
  `phone_number_verified` (from `verifiedField`; absent means false) to the ID token and userinfo.
- **`amr`** is `["sms"]` and **`acr`** `urn:claviger:acr:sms` for a session signed in by text.
- **Step-up.** `prompt=login` or `max_age=0` asks for a new sign-in, and so a new code; check `amr` and `auth_time`
  in the new ID token.

Identify people by `sub` and `collection`, never by the number: a number can change hands.

## Legal

Texts to US numbers from an application need A2P 10DLC registration (or a toll-free or short code sender) with
your provider. See [sms.md](sms.md#legal).

## The phone number is read-only for its owner

Once an account has a number, its owner cannot change or clear it through the records API or a batch: the save is
refused with `data.<phoneField>.code == "validation_sms_phone_locked"`. Setting the number of an account that has none
stays open. A manager (a superuser, or a request that passes the collection's manage rule) can change it, and the
verified flag then goes false. Until a prove-the-new-number flow exists, changing a number needs a manager.

This closes the "prove your own number, then swap it for the victim's" bypass of the account takeover below: the
proof row of an account (see below) only means something because the number it proved cannot be swapped by the owner.

## Changing a number from your backend

A person who loses their phone number has to be able to move their account to a new one, and the owner cannot do it
themselves (the number is read-only for them, see above). For a backend that knows who the person is (for example after
a support check), an API key can do exactly this and nothing else: the scope `phone:<auth collection>`.

- It is the narrowest of the key scopes, next to `provision:` and `manage:`. `*` does not grant it, and it grants none of
  the others.
- **Only a superuser can own such a key** (the same holds for `manage:` and `provision:`). Creating one as anyone else
  is refused (`400`), and a key row that exists for another owner is refused (`403`) when it is used. Anyone else who passes the collection's `updateRule` could
  otherwise mint a key and take over accounts. The key's owner is a superuser account dedicated to minting it and used
  for nothing else, and the key gets an expiry of one year at most. As with `manage:` and `provision:`, the scope, not
  the account, bounds what the key can do. The collection's `updateRule` does not matter for this scope.
- The collection must have `smsOtp` enabled with a `phoneField`. Without them the scope opens nothing.

**Treat this key as a master key to every account of the collection.** Changing a number is equivalent to signing in as
the account: point it at a number you hold, request a code, sign in. The only limits are the key's expiry and the audit
entry (`meta.apiKeyId`). So:

- keep the key on the backend only, set an expiry of one year at most, and rotate it;
- alert on audit entries for updates that carry `meta.apiKeyId`;
- the person who held the old number, and the old email, is not notified by Claviger. Your backend should notify them.

The one request it allows:

```
PATCH /api/collections/<collection>/records/<id>
Authorization: clv_<prefix>_<secret>
Content-Type: application/json

{"phone": "+12125550199"}
```

The body holds the collection's phone field and nothing else, as a non-empty JSON string. Any other field (email,
password, the verified flag, the token key), an empty value, a create, a delete, a multipart body or another collection
is `403`. The number must be written the way sign-in reads it: strict E.164 in one of the collection's
`allowedRegions`, else the answer is `400` (`validation_invalid_phone`) and nothing changes. A number that another
account already uses answers `400` with `validation_not_unique`, as an update by a superuser does.

The answer is `204 No Content` with no body: nothing about the account is returned, and `expand` and `fields` in the
query are ignored. Sending the number the account already has is a no-op that also answers `204` and changes nothing
(no flag cleared, no sessions ended).

What happens when the number changes:

1. The account has the new number, and the old number finds nobody.
2. The verified flag goes false. The new number is not trusted until a code sent to it proves it.
3. The account's token key is rotated, so every token it holds (including the ones of a person who just lost their
   phone) stops working. Passwords, email and OAuth2 links are untouched.
4. The update is audited like any other write, and the entry's `meta.apiKeyId` names the key.

Recovery flow: the backend changes the number, then tells the person to sign in with a code on the new number. That
sign-in is for the same account, sets the verified flag again and issues the new session. An account that proved a
number before keeps its password and email.

Claviger does not accept the backend's word that the new number is proved, and the key cannot write the verified flag.
A backend (or a stolen key) that could mark a number as proved could point an account at a number it controls and sign
in as the person without any code. The code step does not make the key harmless (a holder of the key who also holds the
new number can sign in, as above); it keeps the flag honest, so your own rules that require a verified number cannot
be satisfied by a key alone, and it ends the account's old sessions.

An account that never proved a number (the flag is false, for example one created by a `provision:` key with a number)
is treated like any pre-created account: the first code on the new number proves it for the first time, and that sign-in
removes its password and email and ends its sessions (see below). An account marked verified by an operator keeps its
standing: the change records its proof, so the first code on the new number is a normal sign-in.

## Account pre-hijacking

**The rule.** Somebody who is not signed in proves an address or a number for the first time (a code, a reset link, a
provider or single sign-on that vouches for the address). What happens depends on what else is proved on the account:

| First proof of | Nothing else on the account is proved | The account has another proved identifier |
|---|---|---|
| the email address: emailed code, password reset, passkey reset | The prover takes the account over | The address comes off the account, which keeps everything else. The proof answers `400` (`first_proof_other_owner`) |
| the email address: OAuth2 with no link yet, single sign-on | The same | The address comes off, and the person goes on to an account of their own |
| the number: text message code | The same | The number comes off, and the sign-in answers `400`. A new code then signs up, where `signUp` is on |
| either, when the field cannot be empty | The same; a number that cannot be emptied stays unproved | Refused with the same `400`; nothing changes |

- **Proved** means a verified email address whose owner can get in with it, or a number whose `verifiedField` is true or that has a proof row. A password,
  a passkey or a linked identity is not a proof: whoever pre-registered the account has those too.
- **Where a text message is the only way in**, a verified address does not count: the holder of the number takes the
  account over, address included, because nobody else could reach it. The address counts as soon as the collection has
  password, emailed code, passkey or provider sign-in on, or a single sign-on connection covers its domain.
- **A takeover** removes the password, every session, passkeys, API keys, TOTP enrollment, linked identities, organization
  memberships, live recovery codes and the other, unproved identifier. Single sign-on keeps the membership of its own
  organization. An emailed code keeps the password when it is only the second of two factors.
- **When an address comes off an account**, its sessions end and its API keys are revoked, as with every change of the email.
- **A signed-in owner** keeps everything when they confirm a number, connect a provider or open the verification link
  (a first verification does remove identities linked before it, and a changed or first email address revokes the API
  keys, as always). An emailed code, a password reset and a passkey reset
  of an unverified account clean it up even then, and spare only the number: a session does not show who made the
  account (somebody else may have signed this browser in to it), and those are the ways an owner takes an account back.
  To confirm an address and keep the sign-in, use the verification link. To confirm a number, call `auth-with-sms-otp`
  with the account's session. The session must come from a sign-in of the last five minutes or a fresh passkey
  (`403 first_proof_sign_in_again` otherwise), because a stolen session must not add a way to sign in.
- **A provider that is already linked** never resets the account because its address differs or is missing. An
  unverified account that has no address gets the provider's and becomes verified; that one sign-in is a takeover.
- **A passkey reset** of an unverified account asks for no authenticator code: the authenticator may be the
  pre-registerer's. A verified account always needs its code.
- **A recovery code from staff** proves no address: it replaces the passkeys only.
- **The emailed verification link** marks the address verified. It also removes the linked identities, and the password
  when password sign-in is off. Passkeys, API keys, memberships and (with password sign-in on) the password stay, because
  the person who clicks may have just signed up. An unproved number stays until a signed-out code on it, which takes it
  off the account.
- **"I did not create this account"** on the hosted verification page is the takeover for that link: it does the whole
  clean-up, verifies the address and offers a new sign-in. See [account-pages.md](account-pages.md).
- **The last owner of an organization** loses that membership in a takeover too. The server logs a warning and writes an
  `org_owner_lost` audit entry with the organization id, and a superuser must name a new owner.

If an operator imported verified addresses together with numbers, set `verifiedField` for the numbers you trust. Otherwise
the first code on such a number takes it off the account (or, where a text message is the only way in, takes the account
over and removes the address).

The number is the key of the account. If clients may write the phone field (a public `createRule`, or an `updateRule`
that lets a user set it), someone can create an account with a number that is not theirs before its owner signs in,
with their own email and password. `verifiedField` cannot be set by clients. On the **first** code sign-in that
proves a number for an account that has **never** had a number proved (the `verifiedField` is false and the account
has no row in the internal `_smsOtpProofs` table, written by the server at the first proof) the account is taken back:

- a new random password is set (the old password stops working);
- the token key is refreshed (every existing session ends);
- the email is cleared and its verified flag cleared, so a password reset cannot go to the creator's address;
- every linked OAuth2 identity, passkey, API key and TOTP enrollment of the account is deleted, and so are its
  organization memberships and live recovery codes.

All of it happens in one transaction with the save: if it fails, nothing changes and the sign-in fails.

**Exception:** if the collection's email field is **required**, the unproved email cannot be cleared, so it is kept,
unverified. The password and the sessions are still reset. Whoever set that address cannot take the account back with it,
because the number is now proved (see the table).

An update by the account's own owner that loaded the account before the takeover committed is refused with a `409`
(the stored token key is re-read in a transaction after a no-op write that locks the row, which works on every engine), so it cannot write the old password
hash, token key and email back. A returning user (the number was already proved) keeps password, email and sessions. So does a verified owner who
**changed** their number: the flag goes false on the change, but the account has its proof row, so the first code on the
new number only sets the flag again (a stolen session cannot wipe the owner by signing in on its own number). The row is deleted when a manager empties the account's number (the account is then open to a first proof again). A row is
written at sign-up by code, at the first code sign-in of an already verified account, and when a verified number is
changed. Accounts whose number an operator verified by hand, and whose owner never signed in by code before changing the
number, are covered by the last of these. Accounts verified before this table existed have no row until one of those
happens; an account that was proved before but has the flag false at deploy time is treated as never proved. An account an operator created
with an unverified email and an unproven number loses that email at its first code sign-in; set `verifiedField` to true for
numbers you have proved yourself.

The same clean-up runs when the real owner proves the address on the other squatter paths (see the table). It also
empties an unproved phone number: the number was set before the address was proved and may be the creator's, who could
otherwise sign in by code. The owner sets their number again (or a manager does).
**Exception:** a phone field that is required, or whose unique index has no `WHERE phone != ''`, cannot be emptied; the
number stays unproved, a warning with the record id is logged, and a code on it signs nobody in until the signed-in owner
confirms it.

**Credential inserts racing a takeover.** An API key, passkey, TOTP enrollment or OAuth2 link made while signed in
runs in a transaction that locks the account row and compares its token key with the one the request authenticated
with; after a takeover they differ, and the request fails with `409`. The takeover takes the same lock before it deletes
credentials, so a credential cannot slip in between. Residual risk: a passkey or TOTP *begin* step (which only stores a
disabled draft) is not guarded; the draft does nothing until the confirm step, which is.

## Before you deploy this version: check the accounts it would take back

From this version on, the first code sign-in of an account whose number was never proved (flag false, no proof row) and whose
email address is not verified deletes its email and password, linked identities, passkeys, API keys, TOTP, organization memberships and recovery codes (see
[Account pre-hijacking](#account-pre-hijacking)). Accounts that an operator or an import created with an email and a
phone number, without ever proving the number, are in that group, and so are accounts that were proved on an older
version and have the flag false today. Count them first (replace `bidders`, `phone`, `phoneVerified` with your
collection and field names; the same SQL runs on SQLite and PostgreSQL):

```sql
-- accounts that lose email and password at their next code sign-in
SELECT COUNT(*) FROM bidders
WHERE phone <> '' AND COALESCE(phoneVerified, FALSE) = FALSE AND email <> '';

-- the same, with who they are, to review them
SELECT id, phone, email FROM bidders
WHERE phone <> '' AND COALESCE(phoneVerified, FALSE) = FALSE AND email <> '';
```

For every number you know to be good (the owner signed up through a channel you trust, or you reached them on that
number), set the flag before the deploy. Do it in the admin UI, with a script that updates the records through the API,
or in SQL when you list the ids from the review above:

```sql
UPDATE bidders SET phoneVerified = TRUE
WHERE id IN ('<id from the review>', '<another id>');
```

A flag set this way is treated as proved: that account keeps its email and password at its next code sign-in, and gets
its proof row then. Numbers you cannot vouch for stay false, and their accounts lose email and password at the first
code sign-in. An account with an email has other ways to sign in only until that happens.
