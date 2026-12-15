# Deployment

## Layout

leptiq serves the web clients (built from [leptiq/webclients](https://github.com/leptiq/webclients))
in one of two layouts. Set `layout` in the config to match how you built them
(`LAYOUT=` in `leptiq/build.sh`).

**Subdomains** (`layout = "subdomain"`, the default; Proton's own layout):

| Host | Serves |
|---|---|
| `pass.example.com` | Pass web app (static files, `applications/pass/dist`) and `/api` → leptiq |
| `account.example.com` | Account app (static files, sign-in) and `/api` → leptiq |
| `drive.example.com` | Drive web app (static files, `applications/drive/dist`) and `/api` → leptiq |
| `lumo.example.com` | Assistant web app (`applications/lumo/dist`) and `/api` → leptiq (disable response buffering for streaming) |
| `account-api.example.com` | → leptiq (the account app's anti-abuse challenge frame, `/challenge/v4/html`) |
| `api.example.com` | API root for the Android app (`PROD_ENV_URL=example.com`) |

leptiq answers on both `/api/...` and `/...` (`base_paths` in the config), so one
instance can serve all of these hosts. App URLs are `<app>.<parent domain of
public_url>`; set them one by one in `[app_urls]` if yours differ.

**Paths** (`layout = "path"`): one host, one path per app:
`leptiq.example.com/account/`, `/pass/`, `/drive/`, `/lumo/`, with the API at
`/api`. Set `base_paths = ["/api"]` so the API does not also answer at the host
root, where the apps live. The apps then share one origin: they share the
signed-in session, and any of them can read the others' data in the browser,
so a flaw in one app exposes all of them. Prefer subdomains when you can.

The account app's sign-in and signup forms load an iframe from
`account-api.<domain>/challenge/v4/html` (Proton's bot detection; it also draws
the username field). leptiq serves a stand-in that draws the fields and
reports an empty fingerprint. Without that host the forms wait for the frame
to time out (about a minute) and the username field is missing. In the path
layout the apps load it from their own host instead
(`leptiq.example.com/api/challenge/v4/html`), so no `account-api` host is
needed.

## Server discovery

The browser extension, Pass desktop and the Authenticator ask their users for
your server's domain, then read `https://<domain>/.well-known/leptiq`. Nothing
else is configured in the clients. leptiq answers that path on every host it
serves; the domain your users type must serve it too:

- If it is one of leptiq's hosts (`pass.example.com`, or `leptiq.example.com`
  in the path layout), proxy `/.well-known/leptiq` to leptiq like `/api`.
- To let users type the bare `example.com` while your website runs there,
  proxy that one path from the website's server, or serve a copy of the
  document as a static file (`curl https://pass.example.com/.well-known/leptiq`;
  copy it again after changing the configuration).

There is no fallback and no DNS record: clients show the URL they tried when it
does not answer. Only HTTPS is used. A self-signed certificate works once its
CA is installed in the trust store of each device (and of the server, see
[Private CAs](#private-cas-and-self-signed-certificates)).

The document lists the API and app URLs, whether invites and OIDC are on, the
oldest client versions the server accepts (`min_client_versions`, by client
name as in `x-pm-appversion`; older clients get "update required"), a custom
SRP modulus key, and `support_url`, where the clients' help links go.

### Caddy example (subdomains)

```caddy
example.com {
    # Your website; let users type example.com in the clients.
    handle /.well-known/leptiq {
        reverse_proxy 127.0.0.1:8080
    }
    # ...
}

pass.example.com {
    handle /api/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle /.well-known/leptiq {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        root * /srv/proton-pass-web
        try_files {path} /index.html
        file_server
    }
}

account.example.com {
    handle /api/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle /.well-known/leptiq {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        root * /srv/proton-account
        # Same routing as the app's .htaccess: the signed-in pages (/u/<n>/...)
        # are a separate page, private.html. Serving index.html there makes the
        # sign-in page redirect back to /u/<n>/... forever.
        @html path / *.html /u/* /switch* /login* /signup* /pre-invite* /sso*
        header @html Cache-Control "no-cache, no-store, must-revalidate"
        @private path /u/*
        rewrite @private /private.html
        @oauth path /oauth/callback*
        rewrite @oauth /oauth.html
        try_files {path} {path}/index.html /index.html
        file_server
    }
}

account-api.example.com, api.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Caddy example (paths)

```caddy
leptiq.example.com {
    handle /api/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle /.well-known/leptiq {
        reverse_proxy 127.0.0.1:8080
    }
    handle_path /account/* {
        root * /srv/proton-account
        @private path /u/*
        rewrite @private /private.html
        @oauth path /oauth/callback*
        rewrite @oauth /oauth.html
        try_files {path} {path}/index.html /index.html
        file_server
    }
    handle_path /pass/* {
        root * /srv/proton-pass-web
        try_files {path} /index.html
        file_server
    }
    redir / /account/
}
```

with `public_url = "https://leptiq.example.com"`, `layout = "path"` and
`base_paths = ["/api"]`.

The account app ships an Apache `.htaccess` with its routing rules; the Caddy
blocks above mirror the parts that matter. Its signed-in pages (account
settings, `/u/<n>/...`) work: profile and password, recovery, session
management, language and appearance. Sections for Proton features leptiq
does not have (billing, Sentinel, dark-web monitoring, sign-in history) show
their empty or "upgrade" state.

Set `public_url` to the host serving the API (`https://pass.example.com`, or
`https://leptiq.example.com` in the path layout). Cookies use the `Secure` flag
when `public_url` is https. Set `webauthn_rp_id = "example.com"` so security keys
work on every subdomain.

## Accounts and invitations

There is no self-registration. Accounts come from:

- **Invites.** `leptiq admin invite` prints a single-use signup link
  (`https://account.example.com/pre-invite/<selector>/<token>`).
  `leptiq admin invite --email someone@example.org` sends it by email instead,
  through `[smtp]`, valid for 7 days. Admins can also send invites with
  `POST /api/leptiq/v1/admin/invites` `{"Email": "..."}`. The first account
  created becomes the instance admin.
- **OIDC sign-in**, when `[oidc]` is on (below): the provider decides who gets in.

`signup = "closed"` turns invites off, so that accounts only come from OIDC.

## OIDC sign-in

Users can sign in with an OpenID Connect provider (Microsoft Entra ID,
Keycloak, Authentik, any standard provider) instead of a password. The
provider is the gatekeeper: anyone it authenticates gets an account at their
first sign-in, named after `username_claim` (the part before `@`, with a
number added if the name is taken) with the address `<username>@<mail_domain>`.
An account signs in either with the provider or with a password, never both:
existing password accounts keep their password, and are not linked to a
provider identity.

The account app shows its usual SSO screens: after signing in at the provider,
the user chooses a *backup password* that encrypts their keys (zero-knowledge,
like a password account). On a new browser they either type it again or
approve the browser from one of their signed-in devices (Settings > Security,
or the banner on their other devices). There is no approval by an
administrator.

The provider redirects back to `<public_url>/api/auth/sso/callback` (the API
root, `api_url`, plus `/auth/sso/callback`): with
`public_url = "https://pass.example.com"` that is
`https://pass.example.com/api/auth/sso/callback`. The account app's
`/sso/login` and `/sso/reauth` pages must load the app (the `try_files`
fallback above does).

```toml
signup = "closed"              # optional: no invites, accounts only come from OIDC

[oidc]
enabled = true
name = "Contoso"               # shown on the SSO screens
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
client_id = "<application (client) ID>"
client_secret = "<client secret value>"
scopes = ["openid", "profile", "email"]
subject_claim = "oid"          # identifies a user for good
username_claim = "preferred_username"
groups_claim = "groups"
admin_group = "<object ID of the admins group>"
key_mode = "password"          # or "server", see below
```

Members of `admin_group` are instance admins. This is checked again at every
OIDC sign-in, so removing someone from the group removes their admin rights
at their next sign-in. `leptiq admin set-admin <user>` (or `--admin=false`)
overrides the group for that user; `leptiq admin clear-admin-override <user>`
makes it follow the group again. Without `admin_group`, admin rights only
come from `set-admin` (and the very first account).

### Microsoft Entra ID

1. Microsoft Entra admin center > App registrations > New registration.
   Supported account types: this organizational directory only. Redirect URI:
   platform *Web*, `https://pass.example.com/api/auth/sso/callback`.
2. Certificates & secrets > New client secret: its *Value* is `client_secret`
   (note when it expires).
3. Token configuration > Add groups claim > *Security groups*, and for the ID
   token choose *Group ID*: the `groups` claim then lists group object IDs.
   Set `admin_group` to the admins group's *Object ID*.
4. Overview: *Application (client) ID* is `client_id`; the issuer is
   `https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0` (a
   tenant ID, not `common` or `organizations`).
5. Use `subject_claim = "oid"`: the user's object ID never changes, unlike
   their UPN or email. `preferred_username` (the UPN) gives the username.

Entra leaves the `groups` claim out for users in more than 200 groups
("group overage") and Leptiq does not query Microsoft Graph, so those users
are not admins. Avoid it by emitting only *Groups assigned to the
application* in step 3, and assigning the admins group to the app (Enterprise
applications > the app > Users and groups).

### Keycloak

1. In the realm, Clients > Create client: OpenID Connect, client ID `leptiq`,
   *Client authentication* on, *Standard flow* on. Valid redirect URI:
   `https://pass.example.com/api/auth/sso/callback`.
2. Credentials tab: the client secret.
3. Client scopes > `leptiq-dedicated` > Add mapper > *Group Membership*:
   token claim name `groups`, *Full group path* off, add to ID token.

```toml
[oidc]
enabled = true
name = "Example SSO"
issuer = "https://sso.example.com/realms/example"
client_id = "leptiq"
client_secret = "..."
subject_claim = "sub"
username_claim = "preferred_username"
groups_claim = "groups"
admin_group = "leptiq-admins"
```

### Private CAs and self-signed certificates

Leptiq reaches the provider (metadata, token endpoint, keys) over HTTPS and
trusts both the public web CAs and the operating system's trust store. For
a provider whose certificate comes from an internal CA (or is self-signed),
install that CA certificate into the system store of the machine running
leptiq:

```bash
cp internal-ca.crt /usr/local/share/ca-certificates/
update-ca-certificates
```

In Docker, do the same in a derived image (the image already has
`ca-certificates`):

```dockerfile
FROM leptiq
COPY internal-ca.crt /usr/local/share/ca-certificates/
RUN update-ca-certificates
```

The store is read when leptiq starts: restart it after adding a CA.

### Key modes

- `key_mode = "password"` (default, zero-knowledge): users choose a backup
  password at their first sign-in. It never reaches the server, which cannot
  read their data.
- `key_mode = "server"`: the server creates a random secret per user and
  hands it to the client after every OIDC sign-in (`LeptiqVaultSecret`);
  clients that support it use it as the backup password, so users never type
  one. **This is not zero-knowledge:** whoever runs the server, or can read
  its database or backups, can unlock these accounts' keys and decrypt their
  data. Use it only where that trade-off is acceptable. Switching modes does
  not re-encrypt existing accounts: choose before users sign in.

## Database

- SQLite: `database_url = "sqlite:///var/lib/leptiq/leptiq.db?mode=rwc"`. Uses a
  single connection in WAL mode; fine for families and small teams.
- PostgreSQL: `database_url = "postgres://user:pass@host/db"`.

Migrations run automatically at start-up (`leptiq migrate` runs them alone).

## Backups

Back up the database and `data_dir` (attachment blobs) together. Everything in
them is end-to-end encrypted, except metadata such as usernames, email addresses,
item counts and timestamps.

## Email

Outbound mail (alias forwarding and mailbox verification codes) goes through an
SMTP relay:

```toml
[smtp]
host = "smtp.example.com"
port = 587
username = "leptiq@example.com"
password = "..."
from = "leptiq@example.com"
security = "starttls"   # or "tls" / "none"
```

Without a relay, verification codes are written to the log.

## Aliases

```toml
[pass.alias]
enabled = true
domains = ["alias.example.com"]
smtp_listen = "127.0.0.1:2525"
mx_host = "mx.example.com"
max_aliases = 0          # 0 = unlimited
```

The built-in SMTP listener only accepts mail for existing aliases and reverse
aliases. Put a real MTA (Postfix, Haraka...) in front of it to handle TLS, spam
filtering and retries, and relay the alias domains to `smtp_listen`. Mail
forwarded to a mailbox comes from a per-correspondent reverse alias. Replies
sent to that reverse alias from one of the alias's mailboxes go out from the
alias address.

For users' custom domains, users add a TXT record
`leptiq-verification=<token>` and an MX pointing at `mx_host`. Then they press
"verify" in the client.

## Assistant

The Assistant (Proton's Lumo clients) forwards conversations to an
OpenAI-compatible chat API:

```toml
[assistant]
base_url = "https://opencode.ai/zen/v1"   # default: OpenCode Zen
api_key = "public"                          # Zen's anonymous key for free models
model = "big-pickle"
# models = { "lumo-max" = "some-bigger-model" }   # per client model
# system_prompt = "..."
# server_key_file = "assistant-key.asc"           # default: generated, kept in the DB
```

Any OpenAI-compatible endpoint works: OpenRouter, a local Ollama or llama.cpp
server (`base_url = "http://127.0.0.1:11434/v1"`, `api_key = ""`), or a paid
provider. OpenCode Zen's anonymous free tier is rate limited (and may answer 429
right away); rate limits reach the client as "try again later".

The Lumo web app encrypts prompts to this server's public key, which it fetches
at start-up from `/api/assistant/public-key` (building one in with
`LUMO_PUB_KEY_PATH` still works). Prompts are decrypted on the server and sent to the
model provider in plain text; choose a provider you trust.
