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
| `verifiedField` | Optional bool field. A code sign-in sets it; a change of the number clears it (unless the same save sets it on purpose). It is the `phone_number_verified` claim. |
| `allowedRegions` | ISO 3166 codes a code may be sent to, for example `["US"]`. Required. Within +1, US, CA and the Caribbean regions are told apart by area code, and toll-free, premium (900) and other service numbers belong to no region, so they are never allowed. This is the defence against SMS pumping (toll fraud). |
| `signUp` | A number with no account creates one when its code is used: the number, the verified flag, no email, a random password nobody knows. It bypasses the collection's create rule; turning it on is the decision. The email field must not be required. |
| `length` | Digits of a code, 4 to 10 (default 6). |
| `duration` | Lifetime of a code in seconds, 60 to 1800 (default 300). |
| `template` | The message, with `{OTP}` (required) and `{APP_NAME}`. Default: `{OTP} is your {APP_NAME} sign-in code.` |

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

## API

```
POST /api/collections/{collection}/request-sms-otp   {"phone": "+14155550123"}  -> {"otpId": "..."}
POST /api/collections/{collection}/auth-with-sms-otp {"otpId": "...", "code": "123456"} -> the auth response
```

- **The number** may be E.164 or national; a national number is read in the first allowed region. A number that
  cannot be read is `400` with `data.phone.code == "validation_invalid_phone"`; one outside the allowed regions is
  `validation_sms_otp_region`.
- **The same answer for every number.** An unknown number (with sign-up off) or a banned account gets an `otpId`
  and no text, so the endpoint does not tell who has an account.
- **One live code per number.** A new request replaces the previous code.
- **Limits.** Per number, whatever the client address: 3 codes per 15 minutes and 10 per day (`429` beyond). The
  per-address `requestOTP` / `authWithOTP` rate limit rules apply as for email OTP. Five wrong codes end a code.
  The CAPTCHA action `otp_request` (Settings, CAPTCHA, #91) covers the request.
- **Single use.** A used code is deleted before the sign-in completes. A code for a number that changed after it was
  sent is refused.
- **No sender configured** is `503`.
- The session auth method is `sms`.

The message ends with a line `@<host> #<code>` when the application URL is `https`, so phones offer the code for
autofill on that site only (Web OTP on Android, domain-bound codes on iOS). The hosted page uses it.

Codes are kept in the `_smsOtps` system collection (superusers only): the number, a hash of the code bound to the
collection and the number, the attempt count and the expiry. Rows live minutes.

## OpenID Connect

- **The hosted sign-in page** shows a number field and "Text me a code" when the client's collection has the option
  on. A `login_hint` that looks like a phone number fills it in.
- **Scope `phone`** (the client must list it in its `scopes`) adds `phone_number` (E.164) and
  `phone_number_verified` (from `verifiedField`; absent means false) to the ID token and userinfo.
- **`amr`** is `["sms"]` and **`acr`** `urn:claviger:acr:sms` for a session signed in by text.
- **Step-up.** `prompt=login` or `max_age=0` asks for a new sign-in, and so a new code; check `amr` and `auth_time`
  in the new ID token.

Identify people by `sub` and `collection`, never by the number: a number can change hands.

## Legal

Texts to US numbers from an application need A2P 10DLC registration (or a toll-free or short code sender) with
your provider. See [sms.md](sms.md#legal).
