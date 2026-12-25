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
  proxy/Caddyfile            public ACME HTTPS
  proxy/Caddyfile.lan        LAN-only HTTPS with internal CA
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
| `PROXY_DOMAIN` | no | Public or LAN hostname served by Caddy (and Caddy `{$PROXY_DOMAIN}` env) |
| `PLAYOS_WEB_ORIGIN` | no | Origin (scheme://host[:port]) of the PlayOS website and BFF; rendered into `playos-web` redirect/web origins; must match the browser origin |
| `PLAYOS_WEB_DOMAIN` | no | Optional second Caddy site hostname when the website origin differs from `PROXY_DOMAIN` (defaults to `PROXY_DOMAIN`) |
| `PLAYOS_WEB_SESSION_KEY` | yes | HMAC key for the BFF OIDC state cookie (hex/random string; unset = ephemeral key) |
| `PLAYOS_WEB_SESSION_TTL` | no | BFF session lifetime (default `8h`) |
| `PLAYOS_FOUNDATION_SITE_DIR` | no | Host directory mounted as the static site (default `../../playos-foundation/site`) |
| `KC_HOSTNAME` | no | Issuer URL Keycloak publishes, e.g. `http://localhost:8080` or `https://auth.example.com` |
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
| `PLAYOS_ALLOWED_CLIENTS` | no | Access-token `azp` allowlist (default `playos-device`) |
| `PLAYOS_TICKET_ISSUER` | no | Ticket `iss`; must equal the device's `universe-url` |
| `PLAYOS_TICKET_KEYS` / `PLAYOS_TICKET_ACTIVE_KID` | **yes** (keys) / no | Ed25519 ticket signing key set and active kid |
| `ACCOUNTD_CLIENT_SECRET` | **yes** | Secret for the `playos-accountd` Keycloak service-account client (injected by `apply-secrets.sh`; empty disables on-device registration) |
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
```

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
| Roles | `admin`, `player` (default), `publisher`; default role composite includes `player` |
| Access token lifespan | 300 s |
| SSO idle / max | 1800 s / 36000 s |
| Refresh | revocable, `refreshTokenMaxReuse = 0` |
| Device code lifespan / poll interval | `oauth2DeviceCodeLifespan=600`, `oauth2DevicePollingInterval=5` |
| `playos-web` | public, standard flow, **PKCE S256 required**, direct/implicit off, redirects `${PLAYOS_WEB_ORIGIN}/auth/callback` and `http://localhost:3000/auth/callback`, web origins matching |
| `playos-device` | public, device grant enabled (`oauth2.device.authorization.grant.enabled=true`), direct access grants enabled for Sprint 25's password grant, no redirect URIs |
| `playos-accountd` | confidential service-account client (no standard/direct flows); secret injected by `apply-secrets.sh`; realm-management roles `manage-users` + `view-users`; used by accountd for Sprint 101 on-device registration (player-only) |
| Claims | both clients carry `sub`, `email`, `email_verified`, `preferred_username`, `roles`, `tenant` in **both ID and access tokens** |

`playos-web` gets explicit protocol mappers for email, email verification, preferred
username, realm roles (`roles` top-level array) and the tenant claim. `playos-device` has
the same mappers plus direct access grants, so Sprint 25's device registration/password
flow works against the same client.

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

No SMTP server is configured in the v1 reference deployment, so `verifyEmail` and
`resetPasswordAllowed` are disabled. Local email/password accounts are created without an
email verification round-trip; `email_verified` comes from social IdPs or from an explicit
administrator/user action. To enable verification emails later, configure Keycloak's realm
SMTP settings (via Admin UI/API or by adding the SMTP attributes to the realm template) and
enable `verifyEmail`/`resetPasswordAllowed` there.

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
values. Caddy serves the `PROXY_DOMAIN` and `PLAYOS_WEB_DOMAIN` hostnames, routing
`/realms/*`, `/resources/*`, `/admin/*`, `/api/*`, `/healthz` as above and `/auth/*`,
`/activate*` plus the static site to `web`. For the LAN rehearsal, set
`PLAYOS_WEB_DOMAIN=playos.lan` and include the port in both `PLAYOS_WEB_ORIGIN` and the
realm render (e.g. `PLAYOS_WEB_ORIGIN=https://playos.lan:8443`), then apply the realm so
`playos-web` redirect URIs match.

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

Caddy terminates TLS and forwards to `keycloak:8080` with `X-Forwarded-Proto`.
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
for the scripts, and remove/disable the bootstrap admin through the Admin Console/API.
Changing the bootstrap env vars later does not rotate an already-created admin.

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
