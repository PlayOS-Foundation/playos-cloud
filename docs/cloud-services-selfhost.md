# Self-hosting PlayOSUniverse cloud services (Sprint 109 scaffold)

This guide describes the shared pattern for PlayOSUniverse cloud services beyond P1
accounts: **P4 leaderboards** (`leaderboardd`, Sprint 110), **P5 achievements**
(`achievementd`, Sprint 111), **P3 cloud saves** (`savesd`, Sprint 127) and future
P2/P6 services. The contract is
[Part XV-A — Cloud Services](../../playos-spec/src/cloud-services.md).

Every service is a separate Go binary, PostgreSQL database/role and Caddy route prefix
behind the existing identity stack (`auth.playos.dev`). Services verify short-lived
Ed25519 game tickets against the account service JWKS; they never receive refresh tokens
or Keycloak credentials, and tenant/title come only from the verified claims.

## Shared package: `internal/cloudsvc`

| Piece | API | Purpose |
|---|---|---|
| Config | `LoadConfig() (Config, error)` | Reads `DATABASE_URL`, `PLAYOS_SERVICE_NAME`, `PLAYOS_TICKET_ISSUER`, `PLAYOS_TICKET_JWKS_URL`, `PLAYOS_TENANTS`, `PLAYOS_HTTP_ADDR`, `PLAYOS_RATE_LIMIT_PER_MINUTE` (default 120, 0 disables), `PLAYOS_TRUST_FORWARDED`. Fails fast on missing/invalid required values. |
| Ticket verifier | `NewVerifier(ctx, cfg)`, `(*Verifier).VerifyTicket(raw)` | EdDSA JWT verification against account JWKS (cached 24 h, refreshed once on unknown `kid`, single-flight). Checks `alg`, `kid`, `iss`, `aud == service`, `tenant`, `title`, `sub`, `jti`, `exp` (±60 s), ticket lifetime ≤ 300 s. |
| Auth middleware | `ServiceAuth(next, verifier, service, pathTitleParam)` | Requires `Authorization: Bearer <ticket>`, injects `TicketClaims` into the request context, rejects a path `{title}` mismatch with 403, returns JSON error envelopes (401 `unauthenticated`, 403 `forbidden`, 503 `unavailable`). |
| Claims | `ClaimsFromContext(ctx)` | Read the verified `Tenant`, `Subject`, `Title`, `Audience`, `ID`, `IssuedAt`, `ExpiresAt`. Never read tenant/title from request bodies or query strings. |
| JSON | `WriteJSON`, `WriteError` | `{"error":"code","message":"text"}` error envelope. Never log raw tickets or secrets. |
| Rate limit | `NewRateLimiter(perMinute, trustForwarded)`, `(*RateLimiter).Middleware`, `LimitRequests` | Per-minute fixed window keyed by `tenant/account` after auth (IP fallback); 429 `rate_limited` with `Retry-After: 60`. |
| Database | `OpenDB(ctx, dsn)`, `RunMigrations(ctx, db, fsys)`, `MigrationNames(fsys)` | PostgreSQL connection helper; embedded `.sql` migrations applied in lexical order under `pg_advisory_lock(hashtext('playos_cloud_migrations:' || current_database()))`. Migrations must be idempotent. |
| Health | `HealthHandler(db, service)` | `GET /healthz` → `200 {"ok":true,"service":"..."}`, or `503` when the DB ping fails. |
| Probe | `NewProbeHandler(verifier, db)` | Diagnostic `/healthz` + ticket-protected `/api/v1/probe/{title}` used by tests. |

## Service configuration

Environment (from `.env`/Compose; never committed):

| Variable | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | yes | `postgres://playos_<service>:<password>@postgres:5432/playos_<service>?sslmode=disable` |
| `PLAYOS_SERVICE_NAME` | yes | Audience string (e.g. `leaderboards`, `achievements`), slug `[a-z0-9._-]{1,64}` |
| `PLAYOS_TICKET_ISSUER` | yes | Ticket issuer (`https://auth.playos.dev` on the public deployment) |
| `PLAYOS_TICKET_JWKS_URL` | no | Default `${PLAYOS_TICKET_ISSUER}/api/v1/.well-known/jwks.json`; on Compose use `http://accountd:8080/api/v1/.well-known/jwks.json` or the public issuer URL |
| `PLAYOS_TENANTS` | yes | `tenant=issuer[|jwks_url]` list from `identity/.env`; only configured tenant names are accepted in tickets |
| `PLAYOS_HTTP_ADDR` | no | Default `:8080`; internal Compose network only, never published to the host |
| `PLAYOS_RATE_LIMIT_PER_MINUTE` | no | Default `120`; `0` disables |
| `PLAYOS_TRUST_FORWARDED` | no | `1`/`true` trusts `X-Forwarded-For` for unauthenticated IP keys |

## PostgreSQL database/role pattern

Each service owns **one** database and least-privilege role named `playos_<service>`.
It must never read or write `keycloak` or `playos_account`.

**Existing cluster (including the VPS):** run the idempotent script with the service
password in the environment or `.env`:

```sh
cd playos-cloud/identity
PLAYOS_LEADERBOARDS_DB_PASSWORD='<random>' ./scripts/init-cloud-db.sh leaderboards
```

It creates/updates the role and database (safe to re-run), revokes `PUBLIC` connect from
the service database, and revokes `PUBLIC` connect from `keycloak`/`playos_account` so
one service role cannot connect to another database. It never prints the password.

**Fresh volumes:** `identity/postgres/init/02-cloud-service-dbs.sh` creates a
`playos_<service>` role/database for every `PLAYOS_<SERVICE>_DB_PASSWORD` variable
present in the PostgreSQL container environment. Add the variable to the `postgres`
service in `identity/docker-compose.yml` when a service is introduced.

## Compose and Caddy integration

1. Add the service to `identity/docker-compose.yml` with its own image/build context,
   `DATABASE_URL`, `PLAYOS_SERVICE_NAME`, `PLAYOS_TICKET_ISSUER`,
   `PLAYOS_TICKET_JWKS_URL`, `PLAYOS_TENANTS`, `PLAYOS_HTTP_ADDR`, and no host `ports:`.
   `depends_on: postgres (healthy)`; keep `restart: unless-stopped`.
2. Add the Caddy route **before** the generic `/api/*` handler:

   ```caddyfile
   handle /api/v1/leaderboards/* {
       reverse_proxy leaderboardd:8080
   }
   handle /api/* {
       reverse_proxy accountd:8080
   }
   ```

   Existing `/api/v1/account`, `/api/v1/accounts`, `/api/v1/tickets` and
   `/api/v1/.well-known/jwks.json` must continue to reach `accountd`. Only Caddy exposes
   host 80/443; never publish a service port to the host.
3. Add `GET /healthz` and run migrations on startup before listening. Use the existing
   `http.Server` timeouts (read header 5 s, read/write 10 s, idle 60 s).

## P4 leaderboards service (Sprint 110)

`cmd/leaderboardd` implements the leaderboards API on the shared scaffold:
`GET /api/v1/leaderboards/{title}`, `GET /api/v1/leaderboards/{title}/{board}`
(`limit`, `around`), and `POST /api/v1/leaderboards/{title}/{board}/scores`.

- **Database/role:** `playos_leaderboards`; set `PLAYOS_LEADERBOARDS_DB_PASSWORD` in
  `identity/.env`, then on an existing cluster run
  `./scripts/init-cloud-db.sh leaderboards` (fresh volumes create it automatically via
  `02-cloud-service-dbs.sh`).
- **Compose/Caddy:** service `leaderboardd` (internal port 8080, no host port) and the
  Caddy route `handle /api/v1/leaderboards/*` **before** `handle /api/*`.
- **Import board definitions** from a game manifest (admin CLI inside the container).
  The service entrypoint is the daemon binary, so `import-def` is the **first argument**
  after the service name (never repeat `/usr/local/bin/leaderboardd`), and the manifest
  must be mounted into the container (the image is read-only with a `/tmp` tmpfs):

  ```sh
  docker compose --env-file versions.lock --env-file .env run --rm --no-deps -T \
    -v "$PWD/manifest.json:/tmp/playos-manifest.json:ro" leaderboardd \
    import-def --tenant playos --title com.example.game --manifest /tmp/playos-manifest.json
  ```

  `manifest.json` contains up to 32 `leaderboards` objects (`id`, `name`,
  `description`, `score_type` in `integer|decimal|duration_ms`, `order` in
  `higher|lower`, `min`, `max`, `unit`, `visibility`; `min` and `max` are required and
  the SDK validator/schema reject a board without them). Re-import is idempotent;
  changing `score_type`/`order`/`min`/`max` on an existing board ID is rejected
  (`conflict`) — use a new board ID.
- **Reconcile from the published catalog (Sprint 136):** after a game with
  `leaderboards`/`achievements` is published, run
  `./scripts/sync-cloud-defs.sh` (add `--dry-run` to print the plan and `--app <id>` to
  reconcile one title). It reads the latest published version of every app from
  `playos_marketplace.packages`, mounts the manifest in a throwaway container and runs
  `leaderboardd`/`achievementd import-def`; titles without cloud definitions are skipped
  and the exit code is non-zero if any title fails. Run it again after publishing a new
  version that changes definitions.
- **Best-only semantics:** one row per `(tenant, title, board, account_id)`; `higher`
  keeps max, `lower` keeps min; non-improving submissions return `improved:false`.
  Rankings use `ROW_NUMBER()` with `achieved_at ASC, account_id ASC` tiebreak;
  `around=1` returns the caller's neighborhood (±5) and `me` is always returned when a
  personal entry exists.
- **Auth/flow:** game tickets must have `aud=leaderboards`; `{title}` must equal the
  ticket title; entries store `account_id` only (no email); metadata is a JSON object
  ≤ 1024 bytes; writes are rate-limited per account.
- **Smoke:** `scripts/public-smoke.sh` checks the leaderboards route rejects an
  unauthenticated request with 401 JSON, and `scripts/test-public-config.sh` asserts the
  Caddy route precedes `/api/*`.
- **OpenAPI:** `api/leaderboards.yaml`.
- **Caddyfile updates:** the Caddyfile is a single-file bind mount; after `git pull`
  updates it on a running host, recreate Caddy (`docker compose up -d --force-recreate caddy`)
  so the container remounts the new file inode. A plain `caddy reload` can still see the
  old mounted file.

## P5 achievements service (Sprint 111)

`cmd/achievementd` implements the achievements/trophies API on the shared scaffold:
`GET /api/v1/achievements/{title}`, `POST /api/v1/achievements/{title}/{id}/unlock`
and `POST /api/v1/achievements/{title}/{id}/progress` (`{"value": number}`).

- **Database/role:** `playos_achievements`; set `PLAYOS_ACHIEVEMENTS_DB_PASSWORD` in
  `identity/.env`, then run `./scripts/init-cloud-db.sh achievements` on an existing
  cluster (fresh volumes create it via `02-cloud-service-dbs.sh`).
- **Compose/Caddy:** service `achievementd` (internal 8080, no host port); Caddy route
  `handle /api/v1/achievements/*` **before** `handle /api/*`.
- **Import definitions** from a game manifest (`import-def` as the first argument after
  the service name; mount the manifest):

  ```sh
  docker compose --env-file versions.lock --env-file .env run --rm --no-deps -T \
    -v "$PWD/manifest.json:/tmp/playos-manifest.json:ro" achievementd \
    import-def --tenant playos --title com.example.game --manifest /tmp/playos-manifest.json
  ```

  `manifest.json` may contain up to 128 `achievements` (`id`, `name`, `description`,
  `icon` relative asset path, `hidden`, `points` ≥ 0, `target` > 0). Import is
  idempotent/upsert; definitions are admin-only (submissions never create them). The
  SDK validator/schema require `points` and `target`; the server defaults an omitted
  `points` to 0 and an omitted `target` to 1 so legacy published manifests still import.
  The same `./scripts/sync-cloud-defs.sh` reconcile imports both services from the
  catalog (see P4).
- **Unlocks/progress:** unlock is idempotent (`INSERT ... ON CONFLICT DO NOTHING`);
  repeated unlocks return `first_time:false` and the original `unlocked_at`;
  `total_points` is the sum of all unlocked achievements for the account/title;
  progress is a monotonic high-water mark (`GREATEST`) bounded by `[0, target]` and
  never decreases; unlocks are never deleted.
- **Hidden entries:** the authenticated list masks hidden+locked achievements with
  `name:null`, `description:null`, `icon:null`; they are returned fully once unlocked.
- **Auth/limits:** tickets must have `aud=achievements`; `{title}` must match the ticket
  title; `account_id` only (no email); writes are rate-limited per account.
- **Smoke/OpenAPI:** `public-smoke.sh` checks 401 JSON on `/api/v1/achievements/*`;
  `test-public-config.sh` checks the Caddy route ordering; OpenAPI is
  `api/achievements.yaml`.

## P3 cloud saves service (Sprint 127)

`cmd/savesd` implements the versioned cloud saves API on the shared scaffold:
`GET /api/v1/saves/{title}` (slot metadata), `GET/PUT/DELETE
/api/v1/saves/{title}/{slot}` (download/upload/delete; payloads are canonical base64
JSON, `PUT` carries `base_version`/`sha256`/`payload_base64`, `DELETE` takes
`?base_version=N`). Contract details and conflict semantics are in
`playos-spec/src/sprints/Sprint-127.md` and `api/saves.yaml`.

- **Database/role:** `playos_saves`; set `PLAYOS_SAVES_DB_PASSWORD` in
  `identity/.env`, then run `./scripts/init-cloud-db.sh saves` on an existing cluster
  (fresh volumes create it via `02-cloud-service-dbs.sh`, and `backup-postgres.sh`
  discovers the `playos_%` database automatically).
- **Compose/Caddy:** service `savesd` (internal 8080, no host port, `mem_limit: 256m`,
  hardening anchor) with `caddy.depends_on: savesd: condition: service_healthy`; Caddy
  route `handle /api/v1/saves/*` **before** `handle /api/*`.
- **Limits/config:** defaults `PLAYOS_SAVES_MAX_BYTES=4194304` (4 MiB decoded per slot),
  `PLAYOS_SAVES_MAX_SLOTS=32`, `PLAYOS_SAVES_MAX_TOTAL_BYTES=67108864` per
  `(tenant,title,account)`, and `PLAYOS_SAVES_RATE_LIMIT_PER_MINUTE=120` for writes;
  upload bodies are bounded to base64(max bytes)+4 KiB and responses to 16 MiB.
- **Versioning/conflict:** versions start at 1 and increment per successful upload;
  `base_version` must match the current version (`0` on create) or the service returns
  `409 conflict` with `current` metadata, never overwriting a stale slot. Quota failures
  are `409 quota_exceeded`, oversized bodies `413 too_large`, checksum/base64 validation
  failures `400`.
- **Auth:** tickets must have `aud=saves`; tenant/account/title come only from verified
  claims; `{title}` must equal the ticket title. `libplayos` keeps the local-first mirror
  under `<saves>/.playos/cloud/saves/` (see `playos-tools/docs/cloud-services.md`).
- **Smoke/OpenAPI:** `scripts/public-smoke.sh` checks `/api/v1/saves/*` rejects
  unauthenticated requests with 401 JSON; `test-public-config.sh` asserts the Caddy route
  ordering; `test-public-local.sh` runs a ticket → upload/list/download/conflict/delete
  round-trip over the disposable public stack; OpenAPI is `api/saves.yaml`.

## Backups and restore

`identity/scripts/backup-postgres.sh` discovers `keycloak`, `playos_account` and every
`playos_*` database, dumps each with `pg_dump -U keycloak` (cluster superuser), writes
mode-600 timestamped files to `PLAYOS_BACKUP_DIR` (default
`/var/backups/playos-identity`) and prunes to `PLAYOS_BACKUP_KEEP` (default 14) per
database. The VPS cron runs it daily at 03:00 UTC; Hetzner snapshots are a second layer.

Restore one service database:

```sh
cd playos-cloud/identity
docker compose --env-file versions.lock --env-file .env stop <service>
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d postgres -c 'DROP DATABASE IF EXISTS playos_<service>' \
  -c 'CREATE DATABASE playos_<service> OWNER playos_<service>'
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d playos_<service> < /var/backups/playos-identity/playos_<service>-<stamp>.sql
docker compose --env-file versions.lock --env-file .env start <service>
```

## Tests and CI

```sh
# Go tests (scaffold + all services) in the Go container if Go is not installed on the host:
docker run --rm -v "$PWD":/src -w /src golang:1.22-alpine go test ./...
# Shell syntax:
bash -n identity/scripts/*.sh && sh -n identity/postgres/init/*.sh
# Optional real DB integration test for migrations:
PLAYOS_TEST_DATABASE_URL='postgres://playos_probe:...@127.0.0.1:5432/playos_probe?sslmode=disable' \
  go test ./internal/cloudsvc/...
```

`.github/workflows/account.yml` runs `go test ./...`, `go vet ./...`, the OpenAPI
parse, and script syntax checks. `internal/cloudsvc` unit tests cover invalid/expired/
wrong-audience/tenant/title tickets, JWKS `kid` rotation, tenant isolation, path-title
mismatch, rate limiting and migration discovery; the DB migration test runs when
`PLAYOS_TEST_DATABASE_URL` is set.

## Security notes

- Ticket `iss` is the ticket issuer (`PLAYOS_TICKET_ISSUER`), distinct from the Keycloak
  realm issuer used by `PLAYOS_TENANTS`; `PLAYOS_TENANTS` supplies the allowed tenant
  names for tickets.
- `aud` must equal the service name; a ticket for `leaderboards` cannot call
  `achievements`.
- `title` must match the path `{title}` and comes from the game binding; games cannot
  choose another title.
- Never store emails or passwords in service tables; store `account_id` only.
- Game scores/unlocks are untrusted client reports; enforce bounds/rate limits and keep
  them out of entitlement decisions.

## Marketplace (`store.playos.dev`, Sprint 118)

The hosted marketplace (`marketplaced`) shares this `playos-identity` stack and Postgres
cluster: database `playos_marketplace` (created by `init-cloud-db.sh marketplace`),
package storage on the dedicated `/srv/marketplace` Hetzner volume and store-key seed at
`identity/marketplace/store-key.sec` (included in `backup-postgres.sh`'s restic
snapshot). `backup-postgres.sh` discovers `playos_%` DBs and `restore-drill.sh` restores
`playos_marketplace` with the rest. See `playos-marketplace/docs/vps-deploy.md` for the
volume/DNS/key/publish/rollback runbook and `docs/identity-vps-deploy.md` §8b.
