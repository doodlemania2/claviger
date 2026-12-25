# Hosted account pages: confirm links, forgot password, connecting a provider

These are the public pages and endpoints that let the people in an app collection recover and confirm their accounts without the admin UI. The admin UI (`/_/`) is often behind an edge gateway, because it is the dashboard.

## The links in the auth emails

For every collection except `_superusers`, the verification, password reset, email change and passkey reset emails link to public pages:

| Email | Page |
| --- | --- |
| Verification | `{APP_URL}/auth/confirm-verification/{TOKEN}` |
| Password reset | `{APP_URL}/auth/confirm-password-reset/{TOKEN}` |
| Email change | `{APP_URL}/auth/confirm-email-change/{TOKEN}` |
| Passkey reset | `{APP_URL}/auth/confirm-passkey-reset/{TOKEN}` |

This holds for the built-in templates, and for a stored template that still contains the old `{APP_URL}/_/#/auth/confirm-...` link: that link is rewritten when the email is sent. A template that links elsewhere is left alone. Superusers keep the admin UI links.

The passkey reset page shows the account's email, an optional passkey name, and a button that creates the passkey with the browser (WebAuthn), then removes the old passkeys, as the admin UI page does. It asks for an authenticator app code or a backup code only when the account has an authenticator app: the first attempt is made without a code, and if the server asks for one the field appears. When it is done the page links to the sign-in page (`/passkeys`). The collection must have passkeys turned on.

The verification page shows the email address of the account and two buttons: **Verify my email address**, and **I did not create this account** for a person whose address somebody else signed up with. The second one posts the token to

```
POST /api/collections/{collection}/reject-verification   {"token": "..."}   -> {"next": "/auth/confirm-password-reset/..."}
```

which removes everything that was set on the account (password, sessions, passkeys, API keys, authenticator, linked identities, memberships, an unproved phone number), marks the address verified and returns the page where the owner sets a sign-in: a new password, or a passkey when password sign-in is off (`next` is empty when the collection has neither). It works only while the account is unverified (`400` with `data.token.code == "verification_already_confirmed"` afterwards), only once per link, and at most 10 times in 5 minutes per client address. Opening the link does nothing by itself, so a mail scanner changes nothing. `confirm-verification` is unchanged. An API key cannot call it.

**If your app has its own verification page** (a template that links elsewhere), people there get no such button: a click on your link confirms the account together with whatever password, passkeys and API keys a stranger may have set on it. Add the choice yourself:

1. Show the email address and two buttons, and call nothing when the page opens (mail scanners open links).
2. "Verify": `POST confirm-verification` with the token, as before.
3. "I did not create this account": `POST reject-verification` with the same token, **instead of** confirming. After a confirmation it is refused.
4. On `200`, send the person to `next` when it is not empty. It is a path on the Claviger host (put your `meta.appURL` before it) and holds a short-lived reset token, so do not log it. When it is empty, send them to your sign-in.
5. On `400`, `data.token.code == "verification_already_confirmed"` means the account was confirmed before: offer a password reset. `data.email.code == "first_proof_other_owner"` means a confirmed phone number owns the account, and the address was taken off it. Any other `data.token` error is a spent or expired link.

The pages read the collection from the token, and post the token to the ordinary endpoints (`confirm-verification`, `confirm-password-reset`, `confirm-email-change`, and `confirm-passkey-reset/begin` and `/finish`), which verify it. A token of the wrong kind or an unknown collection shows "This link is invalid or has expired" with status 400. The pages have no inline script or style, send `Referrer-Policy: no-referrer` (the token is in the URL), and are not indexed.

`meta.appURL` must be the public address of the instance, and SMTP must be configured, or no email arrives.

Every hosted page links the Claviger favicon, served at `/api/assets/favicon.svg`, `/api/assets/favicon.ico` and `/api/assets/apple-touch-icon.png`. The site root (`/favicon.ico` and friends) is left to `pb_public`, so an operator can override it.

## Forgot password with a username

```
POST /api/collections/{collection}/request-password-reset-by-identity   {"identity": "parent1"}   -> 204
```

This is `request-password-reset` for the value the person signs in with: any of the collection's password identity fields (email first, as `auth-with-password` does). The reset email goes to the account's email address. The answer is always 204: it never says whether the account exists or has an address. An account without an email address gets nothing; whoever manages it has to set a new password. It shares `request-password-reset`'s rate limit rule (`requestPasswordReset`), its CAPTCHA action (`reset_request`) and its two-minute resend throttle, and it fires `OnRecordRequestPasswordResetRequest`.

The hosted sign-in page (`/oidc/login`) has a "Forgot your password?" link under the password form, which uses this endpoint and shows the same answer whatever happened.

## Connecting an Apple or Microsoft sign-in that matches no account

`auth-with-oauth2` signs in an existing account when the provider identity is already linked, or when the provider's email matches the account's email. Otherwise it creates an account, and a collection whose `createRule` refuses that answers 403. This happens with Apple's Hide My Email, with a provider account under another address, and with accounts that have no email at all.

The status and message of that answer are upstream's (403 "Only superusers can perform this action." for a create rule that is null, 400 for a rule or validation that refuses), and the error data carries a marker a client can test:

```json
{"status": 403, "message": "Only superusers can perform this action.", "data": {"oauth2": {"code": "oauth2_no_account", "message": "..."}}}
```

On the hosted sign-in page that answer now reads "No account uses this {provider} sign-in yet. Sign in with your username and password once, and you can connect it." After the person signs in another way, the page asks "Connect {provider} to this account?" **Connect** runs the provider's sign-in again with the account's token, and `auth-with-oauth2` links the identity to the signed-in account (upstream's behaviour for an authenticated request). **Not now** continues without linking. The page keeps the pending provider in memory only, never in the URL. Linking needs the person's own password sign-in and their own provider sign-in in the same page, so a link cannot attach someone else's identity.

If the account needs a second factor (collection MFA or an enrolled authenticator app), the linking call answers 401 with an `mfaId`; the link is already saved at that point, and the page continues with the account's own sign-in.

An app that calls the API itself (a native app, say) does the same: after the password sign-in, call `auth-with-oauth2` with `Authorization: <the account's token>`, and the provider identity is linked to that account.

Linking by email (no token) to an account that is **not verified** removes its passkeys and resets its password, which is upstream's guard against account pre-hijacking. Let people verify their address (the verification page above) before they use a provider whose email matches, or link with a token as above, which does not touch the password.

### Microsoft: which email is trusted

The built-in Microsoft provider takes the signing-in person's email from one of several sources, set by the provider's `extra.idTokenEmailClaim`: `email_and_xms_edov`, `verified_primary_email`, `any_verified`, or `email`. When it is not set, the source depends on the auth URL:

- **Multi-tenant endpoint** (the default, or an `authURL` containing `/common/`, `/organizations/` or `/consumers/`): only a verified-domain email is used (the id_token `email` claim with `xms_edov` true; the sign-in requests the `openid` scope to get that id_token). `xms_edov` is an optional claim: enable it on the Entra app registration (Token configuration, add optional claim, ID token, `xms_edov`, plus `email`), or no email comes back and the sign-in cannot match or create an account. The Graph `mail` attribute is not, because a tenant administrator can set it to any address and Entra accepts users of any tenant on these endpoints. A person whose email is not verified this way is not matched to an existing account.
- **Pinned tenant** (`authURL` and `tokenURL` carry one tenant id): the Graph `mail` attribute, as upstream, because every user belongs to your own directory. Both URLs count: if either the `authURL` or the `tokenURL` is unset or multi-tenant, the provider is treated as multi-tenant.

An explicit `idTokenEmailClaim` always wins. If you relied on the default `mail` with a multi-tenant URL, either pin the tenant or set `idTokenEmailClaim` to `email` (not recommended).

## Email changes made with an API key drop the links

When an app changes an account's email with a `manage:<collection>` API key, the account is marked unverified, its token key is rotated and its OAuth2 links are removed (`apis/apikey_provision.go`), so the new address has to be proven and nobody keeps access through an old link. This also applies to an account that had no email before. So if a person connects Apple and the app then sets their email, they connect Apple again the next time: the hosted page shows the same "sign in once, then connect" step. Set the email first, then connect, to avoid that.
