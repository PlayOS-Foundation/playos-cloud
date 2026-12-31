# Self-hosting the PlayOSUniverse account layer (Sprint 25)

The account layer has two pieces:

1. **`playos-cloud` Go account service (`cmd/accountd`)** — validates Keycloak
   access tokens against the realm JWKS, serves `/api/v1/account`, mints scoped
   Ed25519 tickets (`/api/v1/tickets`) and publishes the verification JWKS
   (`/api/v1/.well-known/jwks.json`). It runs beside Keycloak in the existing
   `identity/` Compose project.
2. **`playos-account` on-device daemon (C99 musl)** — seals per-profile refresh
   tokens (Monocypher XChaCha20-Poly1305), speaks the Keycloak device and
   password grants, rotates refresh tokens, verifies/caches tickets, and serves
   `/run/playos/account.sock` (shell/tooling) and per-game `PLAYOS_ACCOUNT_FD`
   socketpairs.

The deployed stack uses the same HTTPS origin for both pieces, e.g.
`https://auth.playos.dev` (Sprint 103 public deployment):

- `/realms/*`, `/resources/*` → Keycloak (the public Caddyfile blocks `/realms/master/*` and `/admin/*`)
- `/api/*`, `/healthz` → account service

`identity/proxy/Caddyfile` and `identity/proxy/Caddyfile.lan` implement these
routes.

## Configure and start (self-hoster)

In `playos-cloud/identity/.env` (copy `.env.example` first), set at least:

```sh
ACCOUNT_DB_PASSWORD=strong-account-db-password
PLAYOS_TENANTS="playos=https://auth.playos.dev/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs"
PLAYOS_ALLOWED_CLIENTS=playos-device
PLAYOS_TICKET_ISSUER=https://auth.playos.dev
PLAYOS_TICKET_KEYS='{"k1":"<base64url 32-byte Ed25519 seed>"}'
PLAYOS_TICKET_ACTIVE_KID=k1
```

Generate a ticket signing seed with:

```sh
openssl rand 32 | base64 | tr '+/' '-_' | tr -d '='
```

`PLAYOS_TICKETS_ISSUER` must be the public base URL the device uses
(`universe-url`): the daemon checks the ticket `iss` claim against its
configured `universe-url`.

`PLAYOS_TENANTS` is a comma list of `tenant=issuer[|jwks_url]` entries. The
optional `|jwks_url` is for deployments where the issuer is public but the
account service reaches Keycloak on an internal Compose hostname (for example
`playos=http://localhost:8080/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs`
in the local development stack). The access token's `iss` must match an entry
and its `tenant` claim must equal the mapped tenant; `azp` must be in
`PLAYOS_ALLOWED_CLIENTS`.

Then:

```sh
cd identity
./scripts/apply-realm.sh          # S27 Keycloak realm (already documented)
docker compose --env-file versions.lock --env-file .env build accountd
docker compose --env-file versions.lock --env-file .env up -d accountd caddy
curl -fsS https://<PROXY_DOMAIN>/healthz
```

The PostgreSQL init script in `identity/postgres/init/01-account-db.sh` creates
the separate `playos_account` role/database on a fresh volume; existing volumes
need the role/database created once by an administrator. The account service
runs its embedded SQL migration (`accounts` table) on startup under a
PostgreSQL advisory lock.

## API

OpenAPI: `playos-cloud/api/openapi.yaml` (source of truth for `/api/v1`).

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | liveness |
| GET | `/api/v1/.well-known/jwks.json` | Ed25519 ticket verification keys |
| GET | `/api/v1/account` | authenticated account (`account_id`, `display_name`, `avatar_url: null`, `tenant`) |
| POST | `/api/v1/tickets` | `{service,title}` → signed ticket (≤ 300 s) |

Errors are JSON `{"error":"code","message":"text"}`. Access tokens are validated
for signature (realm JWKS, 24 h cache with `kid`-miss refresh), `iss`, `exp`/
`iat` (±60 s skew), `azp` allowlist, `tenant` claim and non-empty `sub`.
Tickets are EdDSA JWT with `iss`, `sub`, `aud` (service), `tenant`, `title`
(game id), `iat`, `exp` and `jti`. Private signing keys live only in
`PLAYOS_TICKET_KEYS`; the public keys are served in JWKS.

### Ticket key rotation

1. Add a new key to `PLAYOS_TICKET_KEYS`, set `PLAYOS_TICKET_ACTIVE_KID` to it,
   and restart `accountd`.
2. Wait longer than the ticket lifetime (300 s).
3. Remove the old key and restart again.

The daemon refreshes JWKS on an unknown `kid` without restarting.

## On-device daemon (`playos-account`)

Installed to `/usr/sbin/playos-account` (Buildroot package
`br2-external/package/playos-account`); `playos-init` supervises it during
normal boot. The daemon accepts only two optional CLI overrides for testing:
`--data-dir` (default `/data`) and `--run-dir` (default `/run/playos`).

Configuration files under `/data/config/` (optional, 0644):

| File | Default | Purpose |
|---|---|---|
| `universe-url` | `https://auth.playos.dev` | public base URL; issuer = `<url>/realms/<realm>`, API = `<url>/api/v1`; HTTPS only (self-hosters set their own origin) |
| `universe-realm` | `playos` | Keycloak realm |
| `universe-tenant` | `playos` | expected `tenant` claim / ticket tenant |
| `universe-activate-url` | empty | friendly activation URL shown to the user (e.g. `https://auth.playos.dev/activate` served by the `web` BFF; it redirects to Keycloak's verification page); empty uses Keycloak `verification_uri` |
| `universe-ca-bundle` | `/etc/ssl/certs/ca-certificates.crt` | CA bundle for TLS (public deployments use the system CA bundle; LAN rehearsals may point at the internal CA; verification is never disabled) |

On first start the daemon creates `/data/system/account/` (0700) and
`/data/system/account/account.key` (32 random bytes, 0600). Refresh tokens are
sealed (`PLSA1` + nonce + XChaCha20-Poly1305) at
`/data/profiles/<profile>/auth/refresh_token` (dir 0700, file 0600); the key and
auth directories are outside the game Landlock allowlist.

### Busybox/device notes

- The daemon uses shared musl `libcurl` + `ca-certificates`, like
  `playos-update-fetch`. It is not statically linked (the image has no static
  libcurl).
- On-device `curl` is absent; BusyBox `wget` on current images does not validate
  TLS certificates and should not be used to test the account flow.
- `playos-init` binds each game's `PLAYOS_ACCOUNT_FD` socketpair end to the
  daemon with `AccountGameBind` (SCM_RIGHTS) at launch; a missing daemon never
  blocks the launch.

### Cloud services transport (Sprint 112)

Game `Ticket` replies and trusted-shell
`ServiceTicket` replies now include the additive `base_url` field (the configured
`universe-url`) and, for game tickets, `title` (the bound game id). Games never
supply a title or base URL; `libplayos` reads them from the reply and sends the
`Authorization: Bearer <ticket>` request to `/api/v1/{leaderboards,achievements,saves}/*`.
An older daemon without `base_url`/`title` makes cloud calls fall back to local
state (`-ENOTSUP` internally, local-first success from the game API).

The trusted shell uses the peer-checked `/run/playos/account.sock` (root or the
daemon's gid) message:

```json
{"v":1,"type":"ServiceTicket","profile_id":"default",
 "service":"leaderboards","title":"com.example.cloud-demo"}
```

The reply carries `ticket`, `expires_in` and `base_url`, never refresh tokens or
Keycloak credentials. Untrusted peers and invalid profile/service/title values
receive `denied`.

### Behaviour and failure modes

- **Device-code link**: `AccountLinkStart` returns the user code and activation
  URL; Keycloak polls at the server interval (5 s, 600 s lifespan); `slow_down`
  adds 5 s. Cancelling clears the pending flow.
- **Password link**: shell asks for email then a masked OSK password; the
  password is sent once over the local socket and zeroed immediately.
- **Refresh rotation**: Keycloak rotates refresh tokens; the daemon serializes
  refresh, persists the replacement atomically before using it, and never
  retries an old token. `invalid_grant` sets `reauth_required` while keeping the
  local link; the shell offers "Sign in again".
- **Tickets**: cached per `(profile, account, game, service)` with a 60 s
  refresh margin; the daemon verifies every fresh ticket against cloud JWKS
  before handing it to a game. A valid cached ticket (> 5 s remaining) may be
  served while offline; otherwise ticket requests fail with `offline` within
  2 s and the game continues.
- **Unlink**: local-first deletion of the sealed token plus
  `AccountLinkChanged` to init, then Keycloak revocation. If revocation is
  unreachable the daemon writes a sealed `revoke_pending` file and retries it on
  startup/next network success.
- **One account per profile**: linking a profile already linked to another
  account returns `already_linked`; the same account re-auth replaces tokens.

### IPC

- Shell/tooling: `/run/playos/account.sock` (SOCK_SEQPACKET, `0660
  root:playos-trusted`), canonical PLOS framing. Request types:
  `AccountLinkStart`, `AccountLinkPoll`, `AccountLinkPassword`,
  `AccountLinkState`, `AccountUnlink`, `AccountCancel`.
- Init: `AccountLinkChanged` on `/run/playos/control.sock` (init is the only
  writer of `linked_account_id` in `/data/config/profiles.json`) and
  `AccountGameBind` on `account.sock` with one fd via `SCM_RIGHTS`.
- Games: `playos_account_ticket()` in libplayos over `PLAYOS_ACCOUNT_FD`
  (only `Ticket` is accepted; the daemon derives game id/profile from the bind).

## Building and testing

```sh
# Go account service + mock/tests
cd playos-cloud
export PATH=/path/to/go1.22/bin:$PATH
go test ./...
go build ./cmd/accountd ./cmd/mock

# Daemon host build + CTest
cmake -S daemon -B /tmp/playos-account-build
cmake --build /tmp/playos-account-build -j$(nproc)
ctest --test-dir /tmp/playos-account-build --output-on-failure

# Daemon ↔ TS mock contract/integration (device code, password, rotation,
# tickets, unlink/revoke, cancel)
PLAYOS_CLOUD_MOCK_BIN=/tmp/playos-mock \
PLAYOS_ACCOUNT_DAEMON_BIN=/tmp/playos-account-build/playos-account \
  python3 tests/daemon/test_integration.py
```

The identity Compose stack's `identity.yml` workflow continues to cover
Keycloak realm drift/tests; the account workflow runs the Go and daemon suites.

## Realm-per-tenant

Each tenant realm emits its own `tenant` claim. Configure one `PLAYOS_TENANTS`
entry per realm; the account service keys `accounts` by `(tenant, account_id)`
and tickets carry the validated tenant. The daemon is configured for one
`universe-realm` / `universe-tenant` pair per device deployment.

## Backup and upgrade

The account data table lives in the same PostgreSQL instance as Keycloak (its
own database). Back up both (`pg_dump -U keycloak keycloak` and
`pg_dump -U playos_account playos_account`) before upgrades or container
replacement. Ticket signing keys are deployment secrets in `PLAYOS_TICKET_KEYS`;
back them up via your secret store, never in git. The daemon's sealed tokens
live in `/data/profiles/<pid>/auth/` and survive OS A/B updates with `/data`.
