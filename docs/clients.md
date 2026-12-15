# Using the official clients

The browser extension, the web apps, Pass desktop and the Authenticator come
from [leptiq/webclients](https://github.com/leptiq/webclients), Leptiq's fork of
Proton's WebClients (with upstream history). It carries the Leptiq branding,
hides plans and upsells, and builds outside Proton's network. Nothing about a
server is built into them:

```bash
leptiq/build.sh                                       # account, pass, pass-extension
APPS="account pass drive lumo" leptiq/build.sh
APPS=pass-extension BUILD_TARGET=firefox leptiq/build.sh
LAYOUT=path APPS="account pass" leptiq/build.sh       # web apps under example.com/<app>/
```

Android still needs a build per server (`clients/`, below).

## Signing in: the server picker

Like Bitwarden's self-hosted option, the extension, Pass desktop and the
Authenticator first ask for the **domain** of the Leptiq server. They read
`https://<domain>/.well-known/leptiq` (see "Server discovery" in
`docs/deployment.md`), then:

1. If the server signs its own SRP modulus, they show the signing key's
   fingerprint and ask the user to trust it (remembered per server; asked
   again if the key changes).
2. If the server needs a newer client (`min_client_versions`), they say so
   and stop.
3. They open the server's account app, where the user signs in with their
   password (and TOTP or a security key), or with OIDC. The account app hands
   the session to the client.

Only HTTPS is used. For a server with a self-signed certificate, install its CA
first, where each client looks for it:

| Client | Trust store |
|---|---|
| Browser extension, web apps | The browser's (Chrome/Chromium on Linux: the NSS database, `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n leptiq -i ca.crt`; Firefox: its own certificate manager, or `security.enterprise_roots.enabled`) |
| Pass desktop | Windows/macOS: the system store. Linux: the NSS database, as for Chromium |
| Authenticator | The system store (`/etc/ssl/certs`; on Arch `trust anchor ca.crt`, on Debian/Ubuntu `update-ca-certificates`) |

Without it the clients report the server as unreachable (Pass desktop shows
"No network connection").

A client can hold accounts on several servers. One is active at a time; each
account's local data is kept apart, keyed by server and user.

## Browser extension

- Chrome: load `applications/pass-extension/dist` as an unpacked extension
  (`chrome://extensions`, developer mode). Its ID is fixed by the `key` in
  `manifest-chrome.json`: `glkkkgifimmnepiclgobnekgecalmdia`.
- Firefox: load `dist/` as a temporary add-on (`about:debugging`) or sign it with
  `web-ext sign`. Its ID is `pass@leptiq.app`. Firefox only lets the extension
  talk to the account page once the user grants it access to the server's
  sites; the sign-in button asks for it.
- The account page talks to the extension through a content script that the
  extension registers at runtime on the sites of the servers it knows, so no
  server is listed in the manifest.

## Web apps

The account, Pass, Drive and Assistant web apps are served by your server
(subdomains or paths, see `docs/deployment.md`) and use the API on their own
origin. The Assistant fetches the server's key from `/api/assistant/public-key`
at start-up. Accounts are created from invite links (`/pre-invite/...`) or by
OIDC sign-in; there is no "create account" link.

## Pass desktop and Authenticator

Build them from leptiq/webclients like upstream (`applications/pass-desktop`:
`electron-forge make`; `applications/authenticator`: `tauri build`). Neither
needs `API_ENV`.

- **Pass desktop** asks for the server's domain on first start (and from
  "Change" on the sign-in screen), reads its discovery document in the main
  process, and signs in through the server's account app. Accounts on several
  servers are kept apart: sessions, settings, biometric keys and the local
  database are namespaced by server. The Proton certificate pins are gone;
  certificates the operating system does not trust are refused.
- **Authenticator** asks for the domain when you turn on sync. It holds one
  account at a time; each server and user gets its own local database, and
  codes added while signed out stay in the signed-out one.
- **Updates** come from Leptiq's GitHub releases (`pass-desktop-updates` and
  `authenticator-updates` releases hold the update manifests). The
  Authenticator's Tauri updater key is still Proton's, so it refuses every
  update until you set your own. Once, in `applications/authenticator`:

  ```bash
  npx tauri signer generate -w ~/.tauri/leptiq-authenticator.key
  ```

  Put the printed public key in `plugins.updater.pubkey` of
  `src-tauri/tauri.conf.json`, and give the release build the private key
  (`TAURI_SIGNING_PRIVATE_KEY`, plus `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` if
  you set one), e.g. as CI secrets. Keep the private key out of the
  repository: anyone holding it can push updates to every installed app.

## Android

```bash
HOST=example.com ./clients/build-android.sh
```

When `PROD_ENV_URL` is set, `android-pass` builds against `https://api.<host>/`
and turns off Proton's certificate pinning. Login uses SRP inside the app. Check
`app/build.gradle.kts` upstream if the Gradle task name has changed.

## Pass CLI

```bash
export PROTON_PASS_ENVIRONMENT=https://pass.example.com
pass login --pat 'pst_...::<key>'
```

The CLI only supports personal-access-token login against custom environments.
leptiq exposes token management at `account/v4/personal-access-token`. The
token's keys are created client-side; see `docs/api.md`.

## iOS

Only QA builds of `protonpass/ios-pass` read the custom-environment settings.
App Store builds always use Proton's servers.

## SRP modulus

Clients accept an SRP modulus signed with Proton's modulus key. By default
leptiq serves the modulus Proton already published and signed. It is a public
2048-bit safe prime, so reusing it costs no security, and nothing needs
trusting.

To use your own, set `srp_modulus_file` to a clearsigned modulus and
`srp_modulus_key_file` to the public key that signed it (leptiq checks the
signature at start-up). Discovery publishes the key; the extension and the
desktop apps show its fingerprint when the server is added, and the web apps
ask once in each browser. Publish the fingerprint (`gpg --fingerprint`) so
users can compare it.
