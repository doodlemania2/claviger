# Passkeys on your own domain

By default every passkey a Claviger instance creates is bound to the instance's
own host (for example `claviger.app`). A collection can instead bind its
passkeys to a domain it owns, such as `fedhome.app`, while the sign-in pages
and the API keep running on the Claviger host (for example
`https://sso.claviger.app`).

## Why

- Phones and password managers list a passkey under its **RP ID**. People who
  use FedHome should see `fedhome.app`, not `claviger.app`.
- A native app (iOS, Android) can only use passkeys of an RP ID it is
  associated with. That association lives on the property's domain and can
  never be hosted on someone else's.
- A property can later move to a different Claviger host without its users
  re-registering, because the passkeys belong to `fedhome.app`, not to the host.

## How it works

The browser runs the ceremony on `https://sso.claviger.app` but is asked to
create the passkey for the RP ID `fedhome.app`. That is normally forbidden. The
**Related Origin Requests** feature allows it when `https://fedhome.app` lists
`https://sso.claviger.app` in `/.well-known/webauthn`.

On the server, a collection with `webauthn.rpId` set uses that RP ID for its
options and for the RP ID hash it verifies. The accepted origin stays the
Claviger origin (`Settings.Meta.AppURL`, or `WEBAUTHN_RP_ORIGINS`); the RP ID
does not have to be a suffix of it. A collection without `webauthn.rpId`
behaves exactly as before (`WEBAUTHN_RP_ID`, else the host of the app URL).

## Steps for a property

1. **Choose the domain.** It must be a domain the property controls and can
   serve HTTPS on, and it should be permanent: a passkey's RP ID can never be
   changed.
2. **Host the related-origins document** at
   `https://<domain>/.well-known/webauthn`, with `Content-Type:
   application/json`, no redirect, and this body:

   ```json
   {"origins": ["https://sso.claviger.app"]}
   ```

   List every Claviger host that runs ceremonies for this RP ID.
3. **Set `webauthn.rpId`** on the collection (superuser only, through the
   normal collection update), for example `"rpId": "fedhome.app"`. It must be a
   lowercase hostname with at least two labels: no scheme, port, path, IP
   address, underscore or trailing dot. Uppercase is rejected, not changed.
4. **Register passkeys.** On a collection with its own `rpId`, new credentials
   are stamped with it. A collection without one leaves the stamp empty, meaning
   "the instance default", so its passkeys keep following the instance default
   exactly as before.

### Browser support and limits

- Chrome and Edge, and Safari 18 and later, support related origin requests.
  **Firefox does not**: there, a passkey for `fedhome.app` cannot be created or
  used on the Claviger host. The hosted pages fall back (see the client work);
  other clients should offer another sign-in method.
- Chrome reads at most five distinct registrable-domain labels from the
  `origins` list (for `https://sso.claviger.app` that label is `claviger`);
  origins beyond that are ignored. Keep the list to the Claviger hosts that
  actually run ceremonies for this RP ID.
- The document must be served over HTTPS from the RP ID itself, not from a
  subdomain or a redirect target.

## Switching a collection that already has passkeys

A credential's RP ID is permanent. The server only lets a credential sign in
when its RP ID equals the collection's current RP ID, where a credential with
no stored RP ID (every credential created before this feature) means **the
instance default RP ID**.

So when `webauthn.rpId` changes (set, changed or cleared):

- Credentials of the previous RP ID are **orphaned**. They stay in the user's
  passkey list (with their RP ID and `usable: false`, so a client can label
  them "registered for claviger.app") and the user can still rename or delete
  them, but sign-in, discoverable sign-in and step-up ignore them.
- A user whose credentials are all orphaned sees the same sign-in response as
  an unknown identity. Nothing reveals that the account exists.
- Switching back to the earlier RP ID makes them usable again.
- Users must register a new passkey for the new RP ID. The email passkey reset
  does this: it registers a credential for the collection's current RP ID, and
  as before it removes **every** credential of the account, whatever RP ID it
  has. Setting an RP ID on a collection of existing users is therefore a
  migration: announce it, and have users register the new passkey first (while
  signed in, with the usual proof) or use the reset.
- The count that decides whether a sensitive action needs a fresh passkey
  (API key creation) counts usable passkeys only, so a user with only orphaned
  passkeys is not locked out of it.

## Native apps

The association files belong on the **property domain**, never on the Claviger
host:

- iOS: `https://fedhome.app/.well-known/apple-app-site-association` with a
  `webcredentials` entry listing the app ID (`TEAMID.app.fedhome.ios`).
- Android: `https://fedhome.app/.well-known/assetlinks.json` with the
  `delegate_permission/common.get_login_creds` relation and the app's package
  name and certificate fingerprint.

## Example: FedHome

Production:

- Domain: `fedhome.app`. Serve `https://fedhome.app/.well-known/webauthn`:
  `{"origins": ["https://sso.claviger.app"]}`
- Collection `users` of the FedHome project: `webauthn.rpId = "fedhome.app"`.

Staging:

- Domain: `staging.fedhome.app`. Serve
  `https://staging.fedhome.app/.well-known/webauthn`:
  `{"origins": ["https://sso-test.claviger.app"]}`
- Staging collection: `webauthn.rpId = "staging.fedhome.app"`.

A staging passkey and a production passkey are different credentials: a
different RP ID means a different credential, even for the same person.

## Troubleshooting

- **`SecurityError` in the browser console**: the browser refused the RP ID.
  Check that `/.well-known/webauthn` returns 200 with JSON (no redirect, no
  HTML), that it lists the exact origin the page runs on (scheme and host, no
  trailing slash), and that the browser supports related origins.
- **"The relying party ID is not a registrable domain suffix of, nor equal to
  the current domain"**: the browser does not know about related origins (for
  example Firefox or an old Safari), or the `.well-known/webauthn` document is
  missing or lists a different origin. Without that document the RP ID must be
  a suffix of the host the page runs on.
- **Sign-in works for new passkeys but not old ones** after changing the RP ID:
  the old passkeys are orphaned, see above.
- **The server logs `webauthn_rp_config_mismatch`**: that is the *instance
  default* RP ID not matching the origin. For a collection RP ID the same
  condition is expected and only logged at debug level
  (`webauthn_rp_related_origin`).

### Known limits

- The pastoral vault's local passkey unlock (PRF) does not pass an RP ID yet, so
  it does not work on a collection that sets its own `rpId`. No such collection
  uses the vault today.
