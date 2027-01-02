# Self-hosting the PlayOS identity backbone (Sprint 27)

Reference deployment of the PlayOSUniverse identity contract (Part XVI): Keycloak +
PostgreSQL behind a Caddy HTTPS reverse proxy, with the `playos` realm kept as code in
`playos-cloud/identity`.

| Component | Pinned image / artifact |
|---|---|
| Keycloak | `quay.io/keycloak/keycloak:26.1` (tag resolves to 26.1.5) |
| PostgreSQL | `postgres:16-alpine` |
| Caddy | `caddy:2.8.4-alpine` |
| Website BFF (`web`) | `Dockerfile.web` (Go 1.22, `cmd/web`, `internal/web`) |
| Realm | `identity/realm/playos-realm.json` (template, no secrets) |

`identity/versions.lock` is the single pin source; `docker-compose.yml` repeats the exact
tags so plain `docker compose up` never uses `latest`. The scripts pass
`--env-file versions.lock --env-file .env` explicitly.

Keycloak is the reference implementation only. The OIDC contract (issuer, realm, roles,
clients, claims) is what PlayOS clients depend on, so it can be replaced by another OIDC
provider that satisfies Part XVI.

## Layout

```text
identity/
  versions.lock              pinned images
  .env.example               every configurable value (copy to .env)
  docker-compose.yml         postgres, keycloak, keycloak-tools, accountd, web, caddy
  proxy/Caddyfile            public ACME HTTPS (single `PROXY_DOMAIN`; /admin + /realms/master blocked)
  proxy/Caddyfile.lan        LAN-only HTTPS with internal CA (two-host LAN rehearsal)
  keycloak/themes/playos/    custom login/registration theme (OpenXMB palette, Space Grotesk + IBM Plex Sans)
  realm/playos-realm.json    committed realm template (no secrets, no generated ids/keys)
  realm/rendered/            git-ignored rendered realm
  realm/export/              git-ignored live export used by drift checks
  scripts/
    render-realm.sh          template + env -> rendered realm
    apply-realm.sh           render, import realm, start Keycloak, inject secrets
    apply-secrets.sh         inject Google/GitHub client secrets via Admin REST
    check-drift.sh           render -> export live -> normalize -> diff (fails on drift)
    check-secrets.sh         secret/:latest hygiene scan
    run-tests.sh             run Sprint 27 contract tests
    filter-realm.jq          drift normalization (ids, generated keys, secrets, ordering)
tests/identity/test_contract.py  contract tests (stdlib Python)
```

## Configuration

Copy `identity/.env.example` to `identity/.env` (`chmod 600 identity/.env`). `.env` is
git-ignored and must never be committed.

| Variable | Secret? | Purpose |
|---|---|---|
| `KC_DB_PASSWORD` | yes | PostgreSQL `keycloak` user password |
| `KC_BOOTSTRAP_ADMIN_USERNAME` / `KC_BOOTSTRAP_ADMIN_PASSWORD` | yes | Keycloak initial master admin (used by scripts unless `KC_ADMIN_*` is set) |
| `KC_ADMIN_USERNAME` / `KC_ADMIN_PASSWORD` | yes | Optional dedicated admin for `apply-secrets.sh` after the bootstrap admin is retired/removed |
| `PROXY_DOMAIN` | no | Public or LAN hostname served by Caddy (Sprint 103 public default `auth.playos.dev`) |
| `PLAYOS_WEB_ORIGIN` | no | Origin (scheme://host[:port]) of the PlayOS website and BFF; rendered into `playos-web` redirect/web origins; must match the browser origin |
| `PLAYOS_SITE_ORIGIN` | no | Public origin of the static `playos.dev` site (default `https://playos.dev`); rendered into the `playos-web` post-logout redirect URIs so sign-out can return to the site |
| `PLAYOS_WEB_DOMAIN` | no | Optional second Caddy site hostname for the two-host LAN Caddyfile; unused by the single-host public Caddyfile |
| `PLAYOS_WEB_SESSION_KEY` | yes | HMAC key for the BFF OIDC state cookie (hex/random string; unset = ephemeral key) |
| `PLAYOS_WEB_SESSION_TTL` | no | BFF session lifetime (default `8h`) |
| `PLAYOS_FOUNDATION_SITE_DIR` | no | Host directory mounted as the static site (default `../../playos-foundation/site`) |
| `KC_HOSTNAME` | no | Issuer URL Keycloak publishes, e.g. `http://localhost:8080` or `https://auth.playos.dev` |
| `KC_PROXY_HEADERS` | no | `xforwarded` when behind Caddy |
| `KEYCLOAK_BIND` / `KEYCLOAK_PORT` | no | Host bind for Keycloak's internal HTTP port (default `127.0.0.1:8080`) |
| `PROXY_BIND` | no | Host bind for Caddy ports (default `0.0.0.0`; set a LAN IP for LAN-only) |
| `PROXY_HTTP_PORT` / `PROXY_HTTPS_PORT` | no | Host ports mapped to Caddy `80`/`443` |
| `ACME_EMAIL` | no | Let's Encrypt account email (public Caddyfile) |
| `CADDYFILE` | no | `./proxy/Caddyfile` (public ACME) or `./proxy/Caddyfile.lan` (internal CA) |
| `PLAYOS_TENANT` | no | Value of the `tenant` claim emitted by the rendered realm |
| `REALM_NAME` | no | Keycloak realm name (default `playos`) |
| `REALM_DISPLAY_NAME` | no | Realm display name (default `PlayOSUniverse`) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | secret (secret only) | Google social IdP; disabled unless both are set |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | secret (secret only) | GitHub social IdP; disabled unless both are set |
| `ACCOUNT_DB_PASSWORD` | yes | Separate `playos_account` PostgreSQL role/database (Sprint 25) |
| `PLAYOS_TENANTS` | no | Account service tenant→issuer(→JWKS URL) map |
| `PLAYOS_ALLOWED_CLIENTS` | no | Access-token `azp` allowlist (default `playos-device,playos-web,playos-cli`) |
| `PLAYOS_WEB_ACCOUNTD_URL` | no | Internal accountd base URL used by the BFF publisher proxy (default `http://accountd:8080`) |
| `PLAYOS_WEB_MARKETPLACE_URL` | no | Internal marketplace base URL used by the BFF publisher console proxy (`/publisher/api/marketplace/*`; compose default `http://marketplaced:8080`) |
| `PLAYOS_WEB_MAX_UPLOAD_BYTES` | no | Streamed upload cap through the BFF publisher console proxy (default `1073741824` = 1 GiB, plus 2 MiB multipart headroom) |
| `PLAYOS_TICKET_ISSUER` | no | Ticket `iss`; must equal the device's `universe-url` |
| `PLAYOS_TICKET_KEYS` / `PLAYOS_TICKET_ACTIVE_KID` | **yes** (keys) / no | Ed25519 ticket signing key set and active kid |
| `ACCOUNTD_CLIENT_SECRET` | **yes** | Secret for the `playos-accountd` Keycloak service-account client (injected by `apply-secrets.sh`; empty disables on-device registration and publisher role grants) |
| `PUBLISHER_CLIENT_SECRET` | no | Secret for the `playos-publisher` Keycloak service-account client (injected by `apply-secrets.sh`; empty disables marketplace publishing) |
| `PLAYOS_REGISTER_RATE_LIMIT` | no | `POST /api/v1/accounts` per-client hourly limit (default 20; 0 disables) |

Discord and Facebook are not configured in v1 (Discord has no built-in Keycloak provider;
Facebook needs app review). They are documented as post-v1 in Sprint 27.

## Fresh-host run (localhost default)

Prerequisites: Docker with Compose v2, `envsubst` (gettext), `jq`, `curl`, Python 3
(for the contract tests).

```sh
cd playos-cloud/identity
cp .env.example .env
# edit KC_DB_PASSWORD, KC_BOOTSTRAP_ADMIN_*, and the local hostname/origin values
chmod 600 .env

./scripts/apply-realm.sh      # render + import + start Keycloak + inject secrets
./scripts/check-drift.sh      # live realm must match the rendered template
./scripts/run-tests.sh        # contract tests (needs the admin credentials above)
./scripts/test-public-config.sh  # host-only Sprint 103 Caddy/env/realm checks
./scripts/public-preflight.sh    # public cutover preflight (ports/DNS/WAN/env)
./scripts/update-public-origin.sh  # user-preserving live realm origin/hardening update
./scripts/public-smoke.sh        # off-LAN DNS/TLS/issuer/admin-blocked/session checks
./scripts/test-public-local.sh   # Sprint 103 disposable local public-stack rehearsal
./scripts/sync-cloud-defs.sh     # Sprint 136 reconcile leaderboard/achievement defs from the published catalog
```

### Local public-stack rehearsal (no VPS/router needed)

`./scripts/test-public-local.sh` starts a disposable Compose project
(`playos-public-test`, separate network/volumes, host ports 18080/18443/18081, dummy secrets,
local Caddy internal CA, origin `https://auth.lvh.me:18443`) that mirrors the public
single-host deployment, then tears it down without touching the live LAN stack. It exercises:

- realm import + `update-public-origin.sh` + `check-drift.sh`;
- `/admin*` and `/realms/master*` returning 404 externally, public issuer and TLS;
- contract tests over public HTTPS with the loopback `KEYCLOAK_ADMIN_BASE` seam
  (`SKIP_BROKER_TEST=1` skips the server-side broker fixture because the local CA is not in
  Keycloak's truststore; CI runs the full fixture with localhost);
- `public-smoke.sh` (local CA via `SMOKE_CACERT`, `CHECK_HTTP=0`);
- BFF login → `/auth/session`, `/activate` redirect to Keycloak device verification, and
  `/auth/register` → Keycloak `prompt=create`.

Verify discovery:

```sh
curl -sS http://localhost:8080/realms/playos/.well-known/openid-configuration | jq .issuer
```

### What `apply-realm.sh` does and its destructive caveat

1. `render-realm.sh` renders the committed template to `realm/rendered/playos-realm.json`.
2. Starts PostgreSQL and waits for it to be healthy.
3. Stops Keycloak, then runs `kc.sh import --file /import/playos-realm.json --override true`.
4. Starts Keycloak and waits for realm discovery.
5. `apply-secrets.sh` injects Google/GitHub client secrets from `.env` via Admin REST and
   enables an IdP only when both its client id and secret are configured.

**Important:** Keycloak's single-file import replaces an existing realm (the log says
`Realm 'playos' already exists. Removing it before import`), which removes all users,
sessions, and generated realm keys. `apply-realm.sh` therefore refuses to run when the
realm already exists unless `FORCE_REALM_IMPORT=1` is set. Use it for initial provisioning
and CI (fresh database). Back up PostgreSQL before any forced re-import; see
[Backup and upgrade](#backup-and-upgrade).

## Realm contract

| Item | Value |
|---|---|
| Realm | `playos`, display `PlayOSUniverse` (tenant copies rename both) |
| Roles | `admin`, `player`, `publisher`, `earlybird` (Early Bird accounts are parked on the welcome page; admin/publisher bypass); default role composite includes `player`; the realm default group `earlybird` grants `earlybird` to every new user |
| Access token lifespan | 300 s |
| SSO idle / max | 1800 s / 36000 s |
| Refresh | revocable, `refreshTokenMaxReuse = 0` |
| Device code lifespan / poll interval | `oauth2DeviceCodeLifespan=600`, `oauth2DevicePollingInterval=5` |
| `playos-web` | public, standard flow, **PKCE S256 required**, direct/implicit off, redirects `${PLAYOS_WEB_ORIGIN}/auth/callback` and `http://localhost:3000/auth/callback`, web origins matching |
| `playos-device` | public, device grant enabled (`oauth2.device.authorization.grant.enabled=true`), direct access grants enabled for Sprint 25's password grant, no redirect URIs |
| `playos-cli` | public, device grant enabled (`oauth2.device.authorization.grant.enabled=true`), standard/direct/service-account flows off, no redirect URIs/web origins; same claim mappers as `playos-web`; used by `playos auth login` (Sprint 126) |
| `playos-accountd` | confidential service-account client (no standard/direct flows); secret injected by `apply-secrets.sh`; realm-management roles `manage-users` + `view-users` + `view-realm` (role lookup for publisher grants); used by accountd for Sprint 101 on-device registration (player-only) and Sprint 126 publisher approvals |
| `playos-publisher` | confidential service-account client (no standard/direct flows); secret injected by `apply-secrets.sh`; realm role `publisher` only; used by publishers/CI for hosted marketplace uploads (Sprint 117, `client_credentials`) |
| Claims | `playos-web` and `playos-cli` carry `sub`, `email`, `email_verified`, `preferred_username`, `roles`, `tenant` in **both ID and access tokens** |

`playos-web` gets explicit protocol mappers for email, email verification, preferred
username, realm roles (`roles` top-level array) and the tenant claim. `playos-cli` gets the
same mappers plus the device grant. `playos-device` has the same mappers plus direct
access grants, so Sprint 25's device registration/password flow works against the same
client.

### Publisher onboarding (Sprint 126)

Signed-in players apply at `https://auth.playos.dev/publisher` (BFF page from the
Foundation `publish.html`); `admin` sessions approve/reject there or via accountd
`/api/v1/publisher/applications`. `accountd` stores applications in
`playos_accounts` (migration `0002_publisher_applications.sql`) and grants the Keycloak
realm role `publisher` through the `playos-accountd` service account on approval, with an
append-only audit trail in `publisher_application_events`. `PLAYOS_ALLOWED_CLIENTS` must
list `playos-web` and `playos-cli` (and `playos-device` on device-enabled deployments),
and `PLAYOS_MARKETPLACE_CLIENTS` must list `playos-web,playos-publisher,playos-cli`.

### Keycloak 26.1 details verified in T1

- Device grant realm attributes are `oauth2DeviceCodeLifespan` and
  `oauth2DevicePollingInterval`; the client attribute is
  `oauth2.device.authorization.grant.enabled`. The device endpoint returns
  `interval: 5` and `expires_in: 600`.
- PKCE enforcement is the client attribute `pkce.code.challenge.method=S256`; missing or
  `plain` challenges return `error=invalid_request` on the redirect.
- Keycloak's export includes generated realm signing keys under
  `components["org.keycloak.keys.KeyProvider"]`; these are stripped from the template and
  excluded from drift comparison. Generated entity ids are also stripped so the template
  can be imported into a fresh database and copied for tenant realms.
- An empty IdP `clientId` is omitted by Keycloak after import; the drift filter normalizes
  that the same way on both sides.

## Social identity providers

Configure the apps in the provider consoles with these callback URLs:

- Google: `https://${PROXY_DOMAIN}/realms/${REALM_NAME}/broker/google/endpoint`
- GitHub: `https://${PROXY_DOMAIN}/realms/${REALM_NAME}/broker/github/endpoint`

Then set `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` and/or
`GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` in `.env` and run:

```sh
./scripts/render-realm.sh
./scripts/apply-secrets.sh
```

(`apply-realm.sh` also calls both.) Leaving a provider's credentials empty leaves it
disabled (hidden on the login page). GitHub requests the `user:email` scope so the verified
primary email is used.

### Verified-email linking decision

`trustEmail` is **false** for both Google and GitHub. The committed realm never relies on
an unverified email to merge accounts. The Sprint 27 contract test
`VerifiedEmailNegativeTests` brokers a second Keycloak realm whose user has
`email_verified=false` and the same email as an existing PlayOS player. Keycloak 26.1.5
does not auto-link: it stops at `first-broker-login` with the explicit prompt
"Account already exists — Review profile / Add to existing account", returns no
authorization code, and leaves the existing user's federated identities empty. Explicit
linking is therefore the enforced behavior. Live Google/GitHub login needs an
internet-visible HTTPS callback; see below.

### SMTP and email verification

By default no SMTP server is configured, so `verifyEmail` and `resetPasswordAllowed` are
disabled. Local email/password accounts are created without an email verification
round-trip; `email_verified` comes from social IdPs or from an explicit administrator/user
action. Sprint 120 adds the environment contract `SMTP_HOST`, `SMTP_PORT` (587),
`SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_FROM_DISPLAY_NAME`, `SMTP_STARTTLS`,
`SMTP_SSL`, `SMTP_AUTH`: when `SMTP_HOST` and `SMTP_FROM` are set, `render-realm.sh`
enables `verifyEmail`/`resetPasswordAllowed` and renders the password-free `smtpServer`
config, while `apply-secrets.sh` injects the password into the live realm. Leave the SMTP
variables empty for local/CI stacks; configure a real relay (or Mailpit for local E2E)
before enabling it. See `docs/security-hardening.md`.

### Live social smoke

Google and GitHub reject private/RFC1918 redirect URIs. For a live login test you need an
internet-visible HTTPS callback — a temporary tunnel pointing at Caddy, or a public test
domain with a valid certificate. Without one, record live social login as **not run
(tunnel/public domain required)**; email/password, PKCE and device grant are fully tested
offline.

## Website BFF and device activation (`web`)

The `web` service (`playos-cloud/cmd/web`, `internal/web`) is the same-origin backend for
the Foundation website and the `playos-web` OIDC client:

- `GET /auth/login?next=…` starts the authorization-code + PKCE (S256) flow against the
  realm; `GET /auth/register` adds `prompt=create` (social provider buttons are
  intentionally not offered until the IdPs are actually wired).
  `GET /auth/callback` exchanges the code server-side, verifies the
  ID token (RS256 via realm JWKS, `iss`, `aud=playos-web`, `nonce`, `exp`), stores the
  session in memory and sets an HttpOnly `playos_session` cookie. `GET /auth/session`
  tells the static pages whether a live backend is present.
- `GET /activate?user_code=…` is the friendly device-link entry point: it requires a
  signed-in BFF session, validates the code and redirects to Keycloak's device
  verification page (`verification_uri_complete`), where the already signed-in user
  approves the `playos-device` grant. Without a code it renders a code-entry form.
- `GET /auth/logout` clears the session and redirects to Keycloak's end-session endpoint.
- Static files from `PLAYOS_FOUNDATION_SITE_DIR` are served at `/`; the site's `auth.js`
  switches from the honest "not live yet" state to `/auth/*` redirects when
  `/auth/session` answers `{"enabled":true}` (static GitHub Pages keeps the not-live
  state).

Compose wires `web` to Keycloak over the internal network for token/JWKS calls while the
browser-facing issuer/redirect URLs use the public `KC_HOSTNAME`/`PLAYOS_WEB_ORIGIN`
values. The public `proxy/Caddyfile` serves the single `PROXY_DOMAIN` hostname, routing
`/realms/*`, `/resources/*` (not `/realms/master/*`), `/api/*`, `/healthz`, `/auth/*`,
`/activate*` and the static site; `/admin/*` and `/realms/master/*` are blocked with 404.
The LAN `proxy/Caddyfile.lan` serves both `PROXY_DOMAIN` and `PLAYOS_WEB_DOMAIN` and still
proxies `/admin/*` for the LAN rehearsal. For the LAN rehearsal, set
`PLAYOS_WEB_DOMAIN=playos.lan` and include the port in both `PLAYOS_WEB_ORIGIN` and the
realm render (e.g. `PLAYOS_WEB_ORIGIN=https://playos.lan:8443`), then apply the realm so
`playos-web` redirect URIs match.

### Cross-origin sign-in for the Store portal (Sprint 133)

The BFF exposes two env-gated allowlists (both default empty = same-origin only):

| Variable | Meaning |
|---|---|
| `PLAYOS_WEB_ALLOWED_NEXT_ORIGINS` | Comma-separated absolute origins (`scheme://host`) accepted as `?next=` targets on `/auth/login`, `/auth/register` and `/auth/logout`; relative paths work as before. Unlisted origins fall back to `/`. |
| `PLAYOS_WEB_CORS_ORIGINS` | Comma-separated absolute origins allowed credentialed CORS on `/auth/session` and `/auth/logout` (`POST`/`GET`/`OPTIONS`); exact origin echo + `Vary: Origin`, never a wildcard. |
| `PLAYOS_WEB_COOKIE_DOMAIN` | Optional session-cookie `Domain` (e.g. `.playos.dev`) so sibling hosts such as `store.playos.dev` receive `playos_session` and can pass the marketplace pre-launch gate; empty keeps the cookie host-only. |

Public deployment values: `PLAYOS_WEB_ALLOWED_NEXT_ORIGINS=https://store.playos.dev,https://playos.dev` and
`PLAYOS_WEB_CORS_ORIGINS=https://store.playos.dev,https://playos.dev`. `playos.dev` is also an
allowed `?next=` target so `/auth/logout?next=https://playos.dev/` returns to the site after
signing out (rendered into the `playos-web` post-logout redirect URIs via `PLAYOS_SITE_ORIGIN`).
Malformed origins fail BFF startup. The portal and the Foundation `Store` link use these to keep one
PlayOSUniverse session across `playos.dev` ↔ `store.playos.dev` ↔ `auth.playos.dev`.

## Public deployment (Sprint 103 — auth.playos.dev)

The public identity origin is a single HTTPS hostname, `https://auth.playos.dev/`
(Keycloak + `accountd` + `web` BFF + static site). GitHub Pages stays at
`https://playos.dev/` and links Sign Up/Sign In/Activate to the public origin.

For the primary single-VPS deployment (Hetzner Cloud, cloud-init, DNS, backups, admin
hardening), follow `docs/identity-vps-deploy.md`. The sections below document the
configuration semantics, the home-router/LAN rehearsal that preceded it, and rollback.

### 1. Back up and preflight

```sh
cd playos-cloud/identity
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  pg_dump -U keycloak keycloak > keycloak-backup-$(date +%F).sql
cp .env .env.lan-backup          # keep the LAN settings for rollback (never commit)
./scripts/public-preflight.sh    # checks auth.playos.dev config, ports, secrets, DNS/CGNAT
```

The preflight fails on leftover placeholders, non-public hostnames, ports 80/443 already in
use or `KEYCLOAK_BIND` not loopback. It prints no secret values.

### 2. Public `.env` values

Update `identity/.env` (mode 0600; never commit). Replace the LAN values and set a persistent
session key (`openssl rand -hex 32`):

```sh
PROXY_DOMAIN=auth.playos.dev
PLAYOS_WEB_ORIGIN=https://auth.playos.dev
KC_HOSTNAME=https://auth.playos.dev
CADDYFILE=./proxy/Caddyfile
ACME_EMAIL=<real ACME mailbox>
PLAYOS_TICKET_ISSUER=https://auth.playos.dev
PLAYOS_TENANTS="playos=https://auth.playos.dev/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs"
PLAYOS_WEB_SESSION_KEY=<persistent random key>
PLAYOS_REGISTER_RATE_LIMIT=20
KEYCLOAK_BIND=127.0.0.1
PROXY_BIND=0.0.0.0
PROXY_HTTP_PORT=8088    # host ports; on this host nginx owns :80, so map WAN 80 -> 8088
PROXY_HTTPS_PORT=8443   # map WAN 443 -> 8443 (use 80/443 if those host ports are free)
```

Remove the LAN `PLAYOS_WEB_DOMAIN`, internal-CA `CADDYFILE.lan`, and LAN ticket issuer
values. `PLAYOS_WEB_DOMAIN` is not used by the public single-host Caddyfile. Caddy still
listens on 80/443 *inside* the container for ACME/HTTPS; the router translates WAN 80/443
to the host ports in `PROXY_HTTP_PORT`/`PROXY_HTTPS_PORT` (for example WAN 80 →
`192.168.0.147:8088` and WAN 443 → `192.168.0.147:8443`).

### 3. Router and DNS

1. Reserve `192.168.0.147` for the Docker host in the router DHCP table.
2. Forward **only** WAN TCP 80 → `192.168.0.147:${PROXY_HTTP_PORT}` and WAN TCP 443 →
   `192.168.0.147:${PROXY_HTTPS_PORT}` (on this host nginx owns :80, so the working
   mapping is WAN 80→`192.168.0.147:8088`, WAN 443→`192.168.0.147:8443`; optional UDP 443).
   Disable UPnP/DMZ; do not forward other ports or 5432.
3. Add `auth.playos.dev` A record → home public IPv4. Leave the `playos.dev` apex GitHub
   Pages records untouched. Use DDNS if the WAN IP is dynamic; omit AAAA unless IPv6 ports
   are also forwarded.
4. Confirm the WAN address is not CGNAT (`curl -s https://api.ipify.org` vs the router WAN
   page). On CGNAT use a tunnel (e.g. Cloudflare Tunnel) to Caddy as the fallback instead
   of port forwarding.
5. Host firewall: permit 80/443; Docker-published ports bypass `ufw`, so confirm with
   `docker compose ps` / `ss -lntp` that only Caddy binds 80/443 and Keycloak stays on
   `127.0.0.1`.

### 4. Apply the public Caddy/realm configuration

```sh
# Validate the single-host public Caddyfile before starting it
docker compose --env-file versions.lock --env-file .env run --rm --no-deps caddy \
  caddy validate --config /etc/caddy/Caddyfile

# Start/refresh the public stack (Keycloak is recreated with the new KC_HOSTNAME)
docker compose --env-file versions.lock --env-file .env up -d postgres keycloak accountd web caddy

# User-preserving live realm update (backup first! never FORCE_REALM_IMPORT on live users)
CONFIRM_PUBLIC_UPDATE=1 ./scripts/update-public-origin.sh
./scripts/check-drift.sh

# Contract tests: public discovery/browser flows + host-local admin API
KEYCLOAK_BASE=https://auth.playos.dev \
KEYCLOAK_ADMIN_BASE=http://127.0.0.1:8080 \
KEYCLOAK_ADMIN_HOST=auth.playos.dev \
  ./scripts/run-tests.sh
./scripts/check-secrets.sh
```

`update-public-origin.sh` updates `playos-web` redirect URIs/web origins and the realm
hardening fields in the live realm without deleting users; use `DRY_RUN=1` to inspect the
planned changes. On a fresh database `./scripts/apply-realm.sh` imports the updated template
directly. The template sets `bruteForceProtected=true`, `failureFactor=10`,
`passwordPolicy=length(12)`, keeps `registrationAllowed=true` and `sslRequired=external`,
and keeps `verifyEmail=false` / `resetPasswordAllowed=false` until SMTP is configured.
Public renders strip the development localhost redirect URI from `playos-web`.

### 5. Admin access (not public)

The public Caddyfile returns 404 for `/admin/*` and `/realms/master/*`. Admin operations run
on the host:

```sh
# Admin API via kcadm inside the container, or loopback with the public Host header:
docker compose --env-file versions.lock --env-file .env exec keycloak \
  /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 --realm master \
  --user "$KC_ADMIN_USERNAME" --password "$KC_ADMIN_PASSWORD"
curl -sS -H 'Host: auth.playos.dev' -H 'X-Forwarded-Proto: https' \
  http://127.0.0.1:8080/admin/realms/playos
```

Create a dedicated `KC_ADMIN_*` master admin, then disable/remove the temporary bootstrap
admin in the master realm before public exposure. Changing the bootstrap env vars later does
not rotate an existing admin.

### 6. Verify from outside the LAN and wire the device

Run from a phone hotspot / Windows machine (not the LAN host):

```sh
./scripts/public-smoke.sh https://auth.playos.dev
```

Then open `https://playos.dev/` → Sign Up → Keycloak registration → callback/session; test
sign in/out and `https://auth.playos.dev/activate?user_code=...`. `scripts/public-smoke.sh`
checks the public issuer/endpoints, HTTP→HTTPS redirect, TLS certificate, `/admin` and
`/realms/master` denial and `/auth/session`.

For device linking over the internet, back up the Ally's `/data/config/universe-*`, then set:

```sh
universe-url=https://auth.playos.dev
universe-activate-url=https://auth.playos.dev/activate
universe-realm=playos
universe-tenant=playos
```

Remove/rename `universe-ca-bundle` and `universe-ca.crt` so the daemon uses the system CA
bundle, restart `playos-account`/the device, and verify device-code link + ticket issuer.
Keep the LAN snapshot for rollback.

### 7. Rollback

Restore `identity/.env.lan-backup`, the LAN Caddyfile, and the PostgreSQL dump; stop the
public Caddy port bindings, remove the router port forwards and the `auth.playos.dev` A
record (or point it back), restore the Ally `universe-*` files, and restart the stack. Keep
the `.env`/backup files out of git.

## LAN-only mode (no public exposure)

Use the LAN Caddyfile with the internal CA. Example `.env` values:

```sh
PROXY_DOMAIN=auth.playos.lan
KC_HOSTNAME=https://auth.playos.lan
PLAYOS_WEB_ORIGIN=https://playos.lan
CADDYFILE=./proxy/Caddyfile.lan
ACME_EMAIL=
KEYCLOAK_BIND=127.0.0.1
PROXY_BIND=192.168.0.147       # the host's LAN IP (or 0.0.0.0 + firewall)
PROXY_HTTP_PORT=80
PROXY_HTTPS_PORT=443
```

If testing on nonstandard ports (for example 8443 because port 80 is occupied), include the
port in `KC_HOSTNAME` (`https://auth.playos.lan:8443`) and in `PROXY_DOMAIN` when it is the
issuer host.

Steps:

1. Map `auth.playos.lan` and `playos.lan` to the host's LAN IP in local DNS (router/Pi-hole)
   or `/etc/hosts` on test clients.
2. Render/apply and start the proxy:
   ```sh
   ./scripts/apply-realm.sh
   docker compose --env-file versions.lock --env-file .env up -d caddy
   ```
3. Install Caddy's internal root CA on clients (browsers, the PlayOS test device):
   ```sh
   docker cp playos-identity-caddy-1:/data/caddy/pki/authorities/local/root.crt caddy-root.crt
   ```
   On a test device import it into the system trust store and browser trust; never commit
   this certificate.
4. Restrict access to the LAN. Bind Caddy to the LAN interface (`PROXY_BIND`) and/or allow
   only the LAN subnet in the host firewall (for example with `ufw`:
   `ufw allow from 192.168.0.0/24 to any port 443 proto tcp` and port 80 for redirects,
   default deny incoming). Do **not** create a router port-forward. Note that
   Docker-published ports can bypass `ufw` on Linux; binding Caddy to the LAN IP or adding
   a `DOCKER-USER` firewall rule avoids exposing it on a WAN interface.
5. Keep `KEYCLOAK_BIND=127.0.0.1` so only Caddy is reachable; Keycloak is not bound to the
   LAN directly.
6. Verify discovery and flows from a LAN client:
   ```sh
   curl --cacert caddy-root.crt https://auth.playos.lan/realms/playos/.well-known/openid-configuration | jq .issuer
   ```
   Email/password, PKCE and the device grant work offline. Social live login still needs
   the internet-visible HTTPS callback described above.

The LAN-only path was rehearsed locally with `auth.playos.lan:8443` (internal CA, Caddy
reverse proxy, no public exposure): discovery returned the LAN issuer, and 11/11 contract
tests passed over HTTPS through Caddy (PKCE positive/negative, device grant, password grant,
claims, roles, IdP config, second-tenant realm; the verified-email broker fixture ran on
localhost because its server-side callback uses the LAN hostname, which containers cannot
resolve without local DNS). Keycloak was bound to `127.0.0.1` and Caddy only to the LAN IP;
no router port-forward was used. The rehearsal host's `ufw` was not modified (no root); the
LAN-subnet firewall rule above is the production setting.

## Reverse proxy and discovery

Caddy terminates TLS and forwards to `keycloak:8080` with `X-Forwarded-Proto` and
`X-Forwarded-Host`.
`KC_PROXY_HEADERS=xforwarded` and `KC_HOSTNAME_STRICT=true` make Keycloak publish the
configured `KC_HOSTNAME` issuer and endpoints in `/.well-known/openid-configuration`.
PlayOS clients should discover the issuer from `KC_HOSTNAME` (or the realm metadata
configured in Sprint 25). Changing `PROXY_DOMAIN`/`KC_HOSTNAME` requires re-rendering (and
re-applying; see the destructive caveat). For localhost development use
`KC_HOSTNAME=http://localhost:8080` and do not start Caddy.

## Realm-per-tenant

The reference realm emits `tenant=playos`. A tenant is a copy of the rendered template with
its own realm name, display name, and tenant claim value — no unassigned user attribute.

```sh
REALM_NAME=playos-tenant2 \
PLAYOS_TENANT=tenant2 \
REALM_DISPLAY_NAME="PlayOSUniverse Tenant 2" \
  ./scripts/render-realm.sh "$PWD/realm/rendered/tenant2-realm.json"

docker compose --env-file versions.lock --env-file .env --profile tools run --rm --no-deps \
  keycloak-tools import --file /import/tenant2-realm.json --override true

SECOND_REALM=playos-tenant2 SECOND_TENANT=tenant2 ./scripts/run-tests.sh
```

Each realm gets its own users, clients, signing keys (generated at import), and tenant
claim. Use separate social IdP credentials per tenant in production; the default render
reuses the `.env` values. The reference and tenant realms are isolated: a token from one
realm has that realm's `iss` and `tenant` only.

## Login / registration theme (PlayOS)

The realm uses `loginTheme: "playos"`. The theme lives in
`identity/keycloak/themes/playos/login` and inherits `keycloak.v2`, overriding the brand
header, footer and styles to match the OpenXMB shell (deep-blue glass card, cyan focus
accent, Space Grotesk display and IBM Plex Sans body fonts, PlayOS mark). `docker-compose.yml`
mounts it read-only at `/opt/keycloak/themes/playos`; Keycloak loads it on restart.
`render-realm.sh` copies `loginTheme` into the rendered realm, and
`update-public-origin.sh` applies it to a live realm without touching users. Theme files
are validated by `scripts/test-public-config.sh` and the identity CI workflow.

## Backup and upgrade

PostgreSQL holds all realm data, users, and signing keys.

Backup:

```sh
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  pg_dump -U keycloak keycloak > keycloak-backup-$(date +%F).sql
```

Restore:

```sh
docker compose --env-file versions.lock --env-file .env stop keycloak
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d postgres -c 'DROP DATABASE keycloak' -c 'CREATE DATABASE keycloak OWNER keycloak'
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d keycloak < keycloak-backup.sql
docker compose --env-file versions.lock --env-file .env start keycloak
```

Upgrade Keycloak/PostgreSQL/Caddy by editing the exact tags in `identity/versions.lock`,
backing up the database first, then:

```sh
docker compose --env-file versions.lock --env-file .env pull
docker compose --env-file versions.lock --env-file .env up -d
./scripts/check-drift.sh
```

Keycloak migrates its schema on startup. Re-run `./scripts/run-tests.sh` and
`./scripts/check-drift.sh` after an upgrade.

Realm template changes on a live deployment: `apply-realm.sh` recreates the realm and
deletes users, so back up first and restore user data, or make individual user-preserving
changes through the Keycloak Admin Console/API and then update the template to match for
future fresh deployments. CI proves the template applies cleanly on a fresh database.

### Bootstrap admin

`KC_BOOTSTRAP_ADMIN_*` creates the temporary master-realm admin on first start. For a
long-lived host, create a dedicated master admin, set `KC_ADMIN_USERNAME`/`KC_ADMIN_PASSWORD`
for the scripts, and remove/disable the bootstrap admin through the Admin API (`kcadm.sh` or
the loopback API; the public Caddyfile blocks `/admin/*`). Changing the bootstrap env vars
later does not rotate an already-created admin. Sprint 120 adds
`KC_AUTOMATION_CLIENT_ID`/`KC_AUTOMATION_CLIENT_SECRET` (master service-account client used
by scripts/tests via `client_credentials`), `apply-hardening.sh` (master/realm policies +
audit events + `CONFIGURE_TOTP` required action on the admin, non-destructive), and
`security-audit.sh`; see `docs/security-hardening.md`.

## Drift check

`check-drift.sh` renders the template with the current env, exports the live realm with
`kc.sh export --users skip`, normalizes both sides with `filter-realm.jq`, and diffs with
`jq -S`.

Normalization removes only documented volatile/secret fields:

- generated entity ids (`id`, `internalId`, `containerId`, `flowId`), `notBefore`,
  `keycloakVersion`;
- generated realm signing keys (`components["org.keycloak.keys.KeyProvider"]`);
- IdP `clientSecret` and client `secret` values;
- ordering of arrays that Keycloak does not guarantee (clients, scopes, mappers, flows,
  roles, components, and config string arrays).

It is proven stable twice in CI and in the local rehearsal: render → import → export →
normalized diff passes on two consecutive import cycles.

## CI

`.github/workflows/identity.yml` runs on changes to `identity/`, `tests/identity/`, and the
workflow: fresh apply, drift check, forced re-apply + second drift check, second-tenant
realm import, contract tests with `SECOND_REALM`/`SECOND_TENANT`, post-test drift check,
and secret/pin scan. Image tags are pinned; no `latest` is allowed.

## Validation summary (reference rehearsal)

- Pinned image: `quay.io/keycloak/keycloak:26.1` → Keycloak 26.1.5, PostgreSQL 16.15,
  Caddy 2.8.4.
- `check-drift.sh`: passed twice after consecutive imports.
- `run-tests.sh`: 12/12 passed (discovery, PKCE positive + missing/plain/wrong-verifier
  negatives, device grant, S25 password grant, claims in ID+access tokens for both clients,
  player vs admin roles, default-role player, Google/GitHub config with `trustEmail=false`,
  verified-email negative fixture, second-tenant realm `playos-tenant2`).
- Social live Google/GitHub login: not run (requires internet-visible HTTPS callback).
- Discord/Facebook: post-v1 pending.
- LAN-only HTTPS rehearsal: performed with internal CA + LAN hostname (`auth.playos.lan:8443`);
  discovery/issuer, PKCE, device grant, password grant, claims, roles and tenant tests
  passed through Caddy over HTTPS; Keycloak bound to loopback, Caddy bound to the LAN IP.
  Host `ufw` was not modified; firewall rule documented for production hosts.
- Drift check normalization verified stable across two consecutive import/export cycles.
