# Deploying the public identity stack on a Hetzner VPS (Sprint 103)

This is the primary path for `https://auth.playos.dev/`: a single Ubuntu LTS VPS (24.04 or
26.04; the live PlayOS VPS runs Ubuntu 26.04.1 as of Sprint 120) at
Hetzner Cloud runs the full identity Compose stack (`postgres`, `keycloak`, `accountd`,
`web`, `caddy`) with a public IPv4 and ports 80/443 reachable. It replaces the
home-router/double-NAT plan; the home LAN Docker stack is no longer required.

For LAN-only testing, Caddy behavior, the realm contract, and rollback details see
`identity-selfhost.md`. This guide covers the concrete VPS runbook.

## 0. What you need

- A Hetzner Cloud account with billing enabled. **CAX11** (2 Arm64/Ampere vCPU, 4 GB RAM,
  40 GB NVMe, 20 TB traffic) is the current entry type — about €6.49/month including the
  public IPv4, excl. VAT. CPX22 (2 AMD vCPU / 4 GB / 80 GB) is an x86 alternative at
  €16.99–19.99/month depending on location.
- An SSH key registered in Hetzner Cloud.
- DNS control for `playos.dev` (GoDaddy). The `playos.dev` apex/Pages records stay
  unchanged; only `auth.playos.dev` points at the VPS.
- The `playos-cloud` and `playos-foundation` repositories reachable from the VPS over
  HTTPS (they are public). If they are ever private, use a deploy key or clone over SSH
  instead of the clone URLs in the cloud-init file.

## 1. Create the server

1. In Hetzner Cloud create a server:
   - **Image:** Ubuntu 24.04 or 26.04 LTS (the live VPS uses 26.04.1)
   - **Type:** CAX11 (2 Arm64 vCPU, 4 GB) — Hetzner may only offer the Arm64 CAX11 here;
     every pinned image (`keycloak:26.1`, `postgres:16-alpine`, `caddy:2.8.4-alpine`,
     `golang:1.22-alpine`) publishes a `linux/arm64` manifest, and Docker builds `accountd`
     and `web` natively on the server.
   - **Location:** closest to your users (e.g. Nuremberg/Falkenstein/Helsinki)
   - **SSH key:** your public key
   - **Public IPv4:** enabled (IPv6 optional)
   - **Firewall:** allow inbound TCP 22, 80, 443 (and UDP 443 if you want HTTP/3); deny
     the rest. Do not expose 5432 or 8080.
   - **Backups:** enable Hetzner automatic backups if the budget allows.
   - **Cloud config:** paste the contents of
     `playos-cloud/identity/deploy/hetzner-cloud-init.yaml`.
2. The cloud-init installs `ca-certificates`, `curl`, `git`, `jq`, `gettext-base`, `ufw`,
   `fail2ban`, `unattended-upgrades`, Docker, adds a 2 GB swapfile (headroom for image
   builds on 4 GB), opens UFW for 22/80/443, creates `/var/backups/playos-identity`, and
   clones:
   - `https://github.com/PlayOS-Foundation/playos-cloud.git` → `/opt/playos-cloud`
   - `https://github.com/PlayOS-Foundation/playos-foundation.git` → `/opt/playos-foundation`
3. Wait for cloud-init to finish, then confirm:

```sh
ssh root@<VPS_IP>
cloud-init status --wait
docker --version
ufw status
ls /opt/playos-cloud/identity /opt/playos-foundation/site
```

If the clones did not run (e.g. repository visibility), clone them manually into `/opt`
with the same paths.

## 2. Point DNS at the VPS

In GoDaddy (or your DNS provider) set:

```text
auth.playos.dev  A  <VPS_IPv4>   TTL 300 (or lowest allowed)
```

Leave the `playos.dev` apex and `www` records that serve GitHub Pages untouched. Do not
create an AAAA record unless you also want IPv6; Caddy handles both if DNS points there.

Confirm resolution from outside the VPS (a phone hotspot or your Windows machine):

```sh
nslookup auth.playos.dev 1.1.1.1
curl -s https://api.ipify.org    # compare with the VPS public IPv4
```

Wait for propagation before starting Caddy; Let's Encrypt HTTP-01 validation needs
`auth.playos.dev` to resolve to the VPS and port 80 to be reachable.

## 3. Configure `.env` on the VPS

```sh
cd /opt/playos-cloud
git pull --ff-only
cd /opt/playos-foundation && git pull --ff-only && cd /opt/playos-cloud/identity

cp .env.example .env
chmod 600 .env
```

Edit `identity/.env` (never commit it). Required public values:

```sh
PROXY_DOMAIN=auth.playos.dev
PLAYOS_WEB_ORIGIN=https://auth.playos.dev
PLAYOS_SITE_ORIGIN=https://playos.dev
KC_HOSTNAME=https://auth.playos.dev
CADDYFILE=./proxy/Caddyfile
ACME_EMAIL=<real ACME mailbox>
PLAYOS_TICKET_ISSUER=https://auth.playos.dev
PLAYOS_TENANTS="playos=https://auth.playos.dev/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs"
PLAYOS_TICKET_ACTIVE_KID=k1
PLAYOS_ALLOWED_CLIENTS=playos-device,playos-web,playos-cli
PLAYOS_REGISTER_RATE_LIMIT=20
KEYCLOAK_BIND=127.0.0.1
KEYCLOAK_PORT=8080
PROXY_BIND=0.0.0.0
PROXY_HTTP_PORT=80
PROXY_HTTPS_PORT=443
PLAYOS_FOUNDATION_SITE_DIR=/opt/playos-foundation/site
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
```

Generate the secrets (print them only into your editor; do not paste them into chat or
logs):

```sh
openssl rand -hex 24   # KC_DB_PASSWORD
openssl rand -hex 24   # ACCOUNT_DB_PASSWORD
openssl rand -hex 24   # ACCOUNTD_CLIENT_SECRET
openssl rand -hex 24   # PUBLISHER_CLIENT_SECRET
openssl rand -hex 32   # PLAYOS_WEB_SESSION_KEY (must stay stable across restarts)
openssl rand 32 | base64 | tr '+/' '-_' | tr -d '='   # seed for PLAYOS_TICKET_KEYS
```

Set:

```sh
KC_DB_PASSWORD=<random>
ACCOUNT_DB_PASSWORD=<random>
ACCOUNTD_CLIENT_SECRET=<random>
PUBLISHER_CLIENT_SECRET=<random>
PLAYOS_WEB_SESSION_KEY=<random hex>
PLAYOS_TICKET_KEYS='{"k1":"<base64url 32-byte seed>"}'
KC_BOOTSTRAP_ADMIN_USERNAME=admin
KC_BOOTSTRAP_ADMIN_PASSWORD=<strong temporary password>
```

`PLAYOS_TICKET_KEYS` maps kid → base64url 32-byte Ed25519 seed; keep `ACTIVE_KID` in the
map. Back up `.env` separately (e.g. Hetzner snapshot or an encrypted copy); losing
`PLAYOS_WEB_SESSION_KEY` or the ticket keys invalidates existing web sessions and device
tickets.

Optional social login: set both `*_CLIENT_ID` and `*_CLIENT_SECRET` for a provider to
enable it; leave both empty to keep it disabled. Configure the provider callback URL as:

```text
https://auth.playos.dev/realms/playos/broker/google/endpoint
https://auth.playos.dev/realms/playos/broker/github/endpoint
```

## 4. Preflight and Caddy validation

```sh
cd /opt/playos-cloud/identity
./scripts/public-preflight.sh

docker compose --env-file versions.lock --env-file .env run --rm --no-deps caddy \
  caddy validate --config /etc/caddy/Caddyfile
```

Preflight fails on placeholders, wrong hostname/origin, non-loopback Keycloak bind, or
ports already in use. On a fresh VPS ports 80/443 are free. It also reports DNS/WAN
reachability from the VPS itself; a warning before DNS propagation is expected.

## 5. Fresh deployment (no users to migrate)

On a fresh database, import the realm and start the stack:

```sh
./scripts/apply-realm.sh
docker compose --env-file versions.lock --env-file .env up -d --build
docker compose --env-file versions.lock --env-file .env ps
```

`apply-realm.sh` renders `realm/playos-realm.json` from `.env`, starts PostgreSQL,
imports the `playos` realm, starts Keycloak, and injects social IdP secrets if configured.
It refuses to replace an existing realm unless `FORCE_REALM_IMPORT=1` (destructive).
`apply-realm.sh` does not start `accountd`, `web`, or `caddy`; the `up -d --build` step
does.

Wait for health, then check drift and secret hygiene:

```sh
./scripts/check-drift.sh
./scripts/check-secrets.sh
```

### Migrating from the home/LAN stack

If you want to keep users/tickets created on the home Docker stack, back up there first
(`./scripts/backup-postgres.sh` with `PLAYOS_BACKUP_DIR` set), copy the dumps to the
VPS, restore them into the VPS PostgreSQL, and start the stack without
`apply-realm.sh`. Then update the live realm in place without deleting users:

```sh
CONFIRM_PUBLIC_UPDATE=1 ./scripts/update-public-origin.sh
```

Never run `FORCE_REALM_IMPORT=1` on a database with real users. See
`identity-selfhost.md` § Public deployment for the detailed migration/backup steps.

## 6. Verify from outside the VPS

From your Windows machine or phone (not the VPS):

```sh
./scripts/public-smoke.sh https://auth.playos.dev
```

The script checks the public issuer/endpoints, HTTP→HTTPS redirect, TLS certificate,
`/admin` and `/realms/master` 404 denial, and `/auth/session`.

Then test in a browser:

1. `https://playos.dev/` → **Sign Up** redirects to Keycloak (`prompt=create`), create an
   account, callback lands on `https://auth.playos.dev/auth/...` with a session.
2. Sign in and sign out.
3. `https://auth.playos.dev/activate` (device linking) opens Keycloak device verification.

Host-side contract tests (public discovery/browser flows plus loopback Admin API):

```sh
KEYCLOAK_BASE=https://auth.playos.dev \
KEYCLOAK_ADMIN_BASE=http://127.0.0.1:8080 \
KEYCLOAK_ADMIN_HOST=auth.playos.dev \
SKIP_BROKER_TEST=1 \
  ./scripts/run-tests.sh
```

Bump `KEYCLOAK_ADMIN_HOST`/URLs if you changed the public hostname.

## 7. Harden the admin before exposure

The public Caddyfile blocks `/admin/*` and `/realms/master/*`, so admin operations run
over loopback on the VPS with the public `Host` header.

1. Create a dedicated master-realm admin and set `KC_ADMIN_USERNAME`/`KC_ADMIN_PASSWORD`
   in `.env` (the scripts prefer `KC_ADMIN_*` over `KC_BOOTSTRAP_ADMIN_*`).
2. Disable or remove the temporary bootstrap admin in the master realm. Changing
   `KC_BOOTSTRAP_ADMIN_*` later does not rotate an existing admin (and `KC_BOOTSTRAP_ADMIN_PASSWORD`
   must stay non-empty for Compose interpolation; leave it inert).
3. Sprint 120: add `KC_AUTOMATION_CLIENT_ID=playos-automation` and
   `KC_AUTOMATION_CLIENT_SECRET=<openssl rand -hex 32>` to `.env` (never print it).
4. Back up PostgreSQL, then run the non-destructive hardening script:

   ```sh
   cd /opt/playos-cloud/identity
   ./scripts/backup-postgres.sh
   CONFIRM_HARDENING=1 ./scripts/apply-hardening.sh
   ./scripts/check-drift.sh
   ```

   This creates/updates the master `playos-automation` service-account client (mapped to
   the master `admin` role), enables master/realm brute-force and password policy
   (`length(12)`), audit events, sets the `CONFIGURE_TOTP` required action on the
   dedicated admin (operator enrolls the authenticator and stores recovery codes
   offline on the next admin login), keeps `admin` disabled, retains `playos-device`'s
   required password grant, and disables `admin-cli` direct grants once automation is
   proven. Scripts and contract tests now obtain admin tokens through
   `client_credentials` (`lib.sh:admin_token()`/`tests/identity/test_contract.py`).
   The public smoke check confirms `/admin` and `/realms/master` are not reachable
   through `auth.playos.dev`; `security-audit.sh` reports whether TOTP enrollment is
   still pending.

Use `kcadm.sh` inside the container (against `http://localhost:8080`) or the loopback
Admin REST API with `Host: auth.playos.dev` and `X-Forwarded-Proto: https`. Keep a
break-glass path (open SSH session, `ssh -L` local tunnel, Hetzner console) and never run
`apply-realm.sh` with `FORCE_REALM_IMPORT=1` on a realm with users.

## 8. Backups and restore

Back up both databases (Keycloak realm/users + `playos_account`) with the included
script:

```sh
/opt/playos-cloud/identity/scripts/backup-postgres.sh
```

It writes mode-600 SQL dumps to `PLAYOS_BACKUP_DIR` (default
`/var/backups/playos-identity`) and prunes to the newest `PLAYOS_BACKUP_KEEP` (default
14) per database. Schedule it:

```cron
0 3 * * * /opt/playos-cloud/identity/scripts/backup-postgres.sh >> /var/log/playos-identity-backup.log 2>&1
```

Enable Hetzner automatic snapshots/backups as a second layer. Copy dumps off the VPS if
you want protection against losing the server itself.

Sprint 120 adds an encrypted restic snapshot on every backup run: the current SQL dumps,
`identity/.env` and `identity/marketplace/store-key.sec` are snapshotted to
`PLAYOS_BACKUP_OFFSITE_REPOSITORY` when set, otherwise to a local encrypted restic repo
under `/var/backups/playos-identity/restic-repo`. The restic password file defaults to
`/root/.playos-backup-password` (mode 600; generate once with `openssl rand -hex 32`, keep
a copy offline). Retention is 7 daily / 4 weekly / 3 monthly. Install `restic` (`apt-get
install -y restic`, also in cloud-init). To configure offsite backups, create an SFTP
Hetzner Storage Box or S3 bucket, store credentials root-only, set
`PLAYOS_BACKUP_OFFSITE_REPOSITORY` and run `backup-postgres.sh`; verify a snapshot with
`restic snapshots` (never print the password). Rehearse a restore with
`./scripts/restore-drill.sh`, which restores the latest snapshot into a throwaway
PostgreSQL container, verifies the databases/table counts and restored `.env`, cleans up,
and writes `$PLAYOS_BACKUP_DIR/restore-drill.ok`. See `docs/security-hardening.md`.

Restore Keycloak data:

```sh
cd /opt/playos-cloud/identity
docker compose --env-file versions.lock --env-file .env stop keycloak
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d postgres -c 'DROP DATABASE keycloak' -c 'CREATE DATABASE keycloak OWNER keycloak'
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d keycloak < /var/backups/playos-identity/keycloak-<timestamp>.sql
docker compose --env-file versions.lock --env-file .env start keycloak
```

Restore account data:

```sh
docker compose --env-file versions.lock --env-file .env stop accountd
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d postgres -c 'DROP DATABASE playos_account' -c 'CREATE DATABASE playos_account OWNER playos_account'
docker compose --env-file versions.lock --env-file .env exec -T postgres \
  psql -U keycloak -d playos_account < /var/backups/playos-identity/playos_account-<timestamp>.sql
docker compose --env-file versions.lock --env-file .env start accountd
```

The `keycloak` PostgreSQL user is the cluster superuser, so it can dump/restore the
`playos_account` database owned by `playos_account`.

## 8a. Security hardening (Sprint 120)

Sprint 120 also adds shared Caddy security headers/HSTS on all public responses
(`(playos_security_headers)` snippet in `proxy/Caddyfile`, imported by the auth site and
S118's store site; `/admin` + `/realms/master` remain 404), hardened non-root Compose
services (no-new-privileges, `cap_drop`, read-only rootfs/tmpfs, memory/CPU/pids limits,
Compose log rotation), SSH key-only hardening (no X11/agent forwarding, `AllowTcpForwarding
local` for admin tunnels) persisted in `hetzner-cloud-init.yaml`, and the read-only
`security-audit.sh` gate (`--static` in CI; full run on the VPS). SMTP email verification
and password reset are configured through the `SMTP_*` environment contract; keep
`verifyEmail`/`resetPasswordAllowed` off until real email delivery works. The complete
operator runbook (MFA, SMTP, offsite restic, audit) is in
[`docs/security-hardening.md`](security-hardening.md).

## 8b. Hosted marketplace (`store.playos.dev`, Sprint 118)

`marketplaced` runs in the same `playos-identity` Compose stack on the hardened S120
patterns (non-root 65532, cap_drop ALL, read-only+tmpfs, 512m/0.5CPU limits, log
rotation, healthcheck), with `playos_marketplace` in Postgres, package bytes on a
dedicated 100 GB Hetzner volume mounted at `/srv/marketplace` (owned `65532:65532`,
`nofail` + mountpoint guard), and the store signing seed at
`identity/marketplace/store-key.sec` (owned `65532:65532`, mode 600, dir 700, included
in the restic snapshot). Caddy adds the `{$MARKETPLACE_DOMAIN:store.playos.dev}` site
block importing `(playos_security_headers)` and routing `/api/v1/marketplace/*`,
`/packages/*`, `/healthz` to `marketplaced:8080`; the auth site is unchanged.
`playos-publisher`/`PUBLISHER_CLIENT_SECRET` are already present from Sprint 120 (do
not recreate or run `apply-realm.sh` on the live realm). Required new env:
`PLAYOS_MARKETPLACE_DB_PASSWORD` (append to `.env`, then
`./scripts/init-cloud-db.sh marketplace`); `/opt/playos-marketplace` is cloned on the
VPS and by `hetzner-cloud-init.yaml`. Full step-by-step commands (volume/DNS/key
install/publish smoke/backups/rollback) are in
[`playos-marketplace/docs/vps-deploy.md`](https://github.com/PlayOS-Foundation/playos-marketplace/blob/main/docs/vps-deploy.md);
external smoke: `./scripts/marketplace-smoke.sh https://store.playos.dev` and
`./scripts/public-smoke.sh https://auth.playos.dev`; full `./scripts/security-audit.sh`
checks the store routes/headers/TLS, volume mount/owner/usage and store-key backup.

### Store portal sign-in (Sprint 133)

The PlayOS Store player portal (`https://store.playos.dev`, served by `marketplaced`)
reuses this BFF for player sign-in. Add to `identity/.env`:

```sh
PLAYOS_WEB_ALLOWED_NEXT_ORIGINS=https://store.playos.dev,https://playos.dev
PLAYOS_WEB_CORS_ORIGINS=https://store.playos.dev,https://playos.dev
```

`PLAYOS_WEB_ALLOWED_NEXT_ORIGINS` lets `/auth/login`, `/auth/register` and `/auth/logout`
return to an allowlisted absolute origin (`?next=https://store.playos.dev/...`,
`?next=https://playos.dev/`); relative paths always work. `PLAYOS_SITE_ORIGIN` (default
`https://playos.dev`) adds `https://playos.dev/*` to the `playos-web` post-logout redirect
URIs in the realm template (Keycloak encodes the multi-value attribute with `##`). Update the live realm in place without deleting users by
running the user-preserving `./scripts/update-public-origin.sh` (`DRY_RUN=1` first, then
`CONFIRM_PUBLIC_UPDATE=1` after a backup) — never `apply-realm.sh`/`FORCE_REALM_IMPORT=1`
on a live realm. `PLAYOS_WEB_CORS_ORIGINS` enables exact-origin credentialed CORS
(`Access-Control-Allow-Origin: <origin>`, `Access-Control-Allow-Credentials: true`,
`Vary: Origin`) on `/auth/session` and `/auth/logout` only — `playos.dev` needs it for the
session-aware Store link, `store.playos.dev` for the signed-in header. Empty values keep
the previous same-origin-only behavior; invalid origins fail BFF startup. After editing,
`docker compose up -d web` (the Caddyfile in this repo already routes the store portal
paths to `marketplaced`).

Verify:
```sh
curl -sS -D - -o /dev/null -H 'Origin: https://store.playos.dev' https://auth.playos.dev/auth/session \
  | grep -iE '^(access-control-allow-origin|access-control-allow-credentials|vary):'
curl -sS -D - -o /dev/null -H 'Origin: https://evil.invalid' https://auth.playos.dev/auth/session | grep -i '^access-control' || echo 'ok: no CORS for unlisted origin'
```

## 8c. Publisher self-service and release channels (Sprint 126)

User-preserving update on a live deployment (never `FORCE_REALM_IMPORT`):

1. Back up: `./scripts/backup-postgres.sh`.
2. `git pull --ff-only` in `/opt/playos-cloud`, `/opt/playos-marketplace` and
   `/opt/playos-foundation`.
3. In `identity/.env`, set
   `PLAYOS_ALLOWED_CLIENTS=playos-device,playos-web,playos-cli` and
   `PLAYOS_MARKETPLACE_CLIENTS=playos-web,playos-publisher,playos-cli`.
4. `./scripts/apply-secrets.sh` — injects existing secrets, extends the
   `playos-accountd` realm-management roles with `view-realm`, and creates the
   public `playos-cli` device-grant client from the rendered template when absent.
5. `docker compose --env-file versions.lock --env-file .env up -d --build accountd web marketplaced`
   (migrations run on startup; `web` serves `publish.html` from the Foundation site).
6. Verify: `./scripts/public-smoke.sh https://auth.playos.dev`,
   `./scripts/marketplace-smoke.sh https://store.playos.dev`,
   `./scripts/security-audit.sh`, and `./scripts/check-drift.sh`.

Publisher approval grants the Keycloak `publisher` realm role through `accountd`;
`playos auth login` uses `playos-cli` (device grant) and caches tokens at
`$XDG_CONFIG_HOME/playos/auth.json` or `~/.config/playos/auth.json` (mode 0600).
Channel catalogs live at `/api/v1/marketplace/catalog.json?channel=beta|dev`; the
official catalog stays prod-only.

## 8d. Cloud saves service (`savesd`, Sprint 127/134)

Adds the versioned cloud-saves service from Sprint 127 and its `playos_saves` database.
This is an additive rollout; do not run `apply-realm.sh`/`FORCE_REALM_IMPORT=1` on a live
realm.

1. **Back up first:** `cd /opt/playos-cloud/identity && ./scripts/backup-postgres.sh`
   (writes a restic snapshot and per-DB SQL dumps).
2. **Pull and configure:** `git pull --ff-only` in `/opt/playos-cloud`. Add a generated
   secret to `identity/.env` without printing it:

   ```sh
   if ! grep -q '^PLAYOS_SAVES_DB_PASSWORD=' .env; then
     printf '\nPLAYOS_SAVES_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)" >> .env
     chmod 600 .env
   fi
   ```

   Optional quotas (`PLAYOS_SAVES_MAX_BYTES` default 4 MiB, `PLAYOS_SAVES_MAX_SLOTS` 32,
   `PLAYOS_SAVES_MAX_TOTAL_BYTES` 64 MiB, `PLAYOS_SAVES_RATE_LIMIT_PER_MINUTE` 120) have
   safe defaults in `identity/docker-compose.yml`.
3. **Create the database/role on the existing cluster:**
   `./scripts/init-cloud-db.sh saves` (fresh volumes create it via
   `02-cloud-service-dbs.sh`). Adding the env var changes the `postgres` service
   definition, so avoid a full `docker compose up` that would recreate Postgres now.
4. **Start only the new service and refresh Caddy** (the Caddyfile is a single-file bind
   mount, so force-recreate to remount the new inode and pick up `/api/v1/saves/*`):

   ```sh
   docker compose --env-file versions.lock --env-file .env up -d --no-deps --build savesd
   docker compose --env-file versions.lock --env-file .env up -d --force-recreate --no-deps caddy
   ```

5. **Verify:** `docker compose ... ps` shows `savesd` healthy; an unauthenticated
   `curl -s -o /dev/null -w '%{http_code}' https://auth.playos.dev/api/v1/saves/probe`
   returns `401`; a test account's `playos-device` password grant → accountd
   `POST /api/v1/tickets` (`service=saves`) → PUT/list/download/409-conflict/v2/DELETE
   round-trip succeeds (delete the test slot and temporary test user afterwards);
   `./scripts/public-smoke.sh https://auth.playos.dev` passes (includes the 401 check);
   `./scripts/security-audit.sh` reports 0 failures; `./scripts/backup-postgres.sh` then
   `./scripts/restore-drill.sh` includes `playos_saves` with `save_slots`.
6. **Rollback:** stop savesd (`up -d --scale savesd=0` or remove the service from compose),
   restore the previous Caddyfile/Caddy recreate; `playos_saves` is isolated from the
   other databases and can be dropped/restored independently.

`e2e`/smoke note: the disposable full stack exercises the same flow via
`identity/scripts/test-public-local.sh`; the `savesd` container runs non-root 65532 with
hardening, `mem_limit: 256m`, no host port and `GET /healthz`.

## 8e. Cloud definitions reconcile (`sync-cloud-defs.sh`, Sprint 136)

Leaderboard and achievement definitions are not created by submissions: the services
return `404 unknown_title` until the published manifest's `leaderboards`/`achievements`
are imported (`leaderboardd`/`achievementd` `import-def`). After publishing a package
that declares them (or after fixing its manifest), reconcile the live catalog:

```sh
cd /opt/playos-cloud/identity
./scripts/sync-cloud-defs.sh --dry-run     # print the plan (latest published version per app)
./scripts/sync-cloud-defs.sh              # import definitions for every title with them
./scripts/sync-cloud-defs.sh --app com.example.cloud-demo   # one title
```

The script reads `playos_marketplace.packages` (latest published version per `app_id`),
mounts the manifest in a throwaway container and runs `leaderboardd import-def` /
`achievementd import-def` with `--tenant "${PLAYOS_TENANT:-playos}"` (must be in
`PLAYOS_TENANTS`). Re-running is an idempotent upsert; a board whose
`score_type`/`order`/`min`/`max` changed on an existing id fails with a per-title
`FAIL` line and a non-zero exit. Titles without cloud definitions are reported `skip`.
No schema change, so no extra backup step; `public-smoke.sh` and `security-audit.sh`
are unaffected. To verify a title afterwards, mint a ticket (`service=leaderboards` or
`achievements`) and call the endpoint — `unknown_title` disappears once the import is
done. (2026-12-31: `com.example.cloud-demo` definitions were imported by hand with
`import-def` before this script existed; running the reconcile over it is a no-op.)

## 9. Wire the ROG Ally

Back up `/data/config/universe-*`, then set:

```sh
universe-url=https://auth.playos.dev
universe-activate-url=https://auth.playos.dev/activate
universe-realm=playos
universe-tenant=playos
```

Remove/rename `universe-ca-bundle` and `universe-ca.crt` so the daemon trusts the system
CA bundle, restart `playos-account` or reboot, then run the device link flow and confirm
the ticket issuer is `https://auth.playos.dev`.

## 10. Updates and rollback

Update the stack:

```sh
cd /opt/playos-cloud && git pull --ff-only
cd identity
./scripts/backup-postgres.sh
docker compose --env-file versions.lock --env-file .env pull
docker compose --env-file versions.lock --env-file .env up -d --build
./scripts/check-drift.sh
./scripts/public-smoke.sh https://auth.playos.dev
./scripts/security-audit.sh
```

Roll back a bad identity release by checking out the previous `playos-cloud` commit (or
restoring the `versions.lock` pins), restoring the matching database dump, then
`docker compose ... up -d --build`. DNS rollback is changing the `auth.playos.dev` A
record; the GitHub Pages site continues to serve `playos.dev`.

## Troubleshooting

| Symptom | Check |
|---|---|
| Caddy certificate fails / ACME errors | `docker compose logs caddy`; confirm `auth.playos.dev` A record equals the VPS IPv4, Hetzner firewall allows 80/443, and no other process owns :80/:443 |
| `public-preflight.sh` DNS warning | Wait for DNS propagation; the A record must resolve to the VPS before ACME |
| Sign Up loops or callback fails | Confirm `PLAYOS_WEB_ORIGIN` and `KC_HOSTNAME` are `https://auth.playos.dev`, then re-run `CONFIRM_PUBLIC_UPDATE=1 ./scripts/update-public-origin.sh` |
| `accountd`/JWKS errors | `PLAYOS_TENANTS` must advertise the public issuer with the internal JWKS URL (`http://keycloak:8080/...`) |
| Keycloak admin unreachable | Admin is loopback-only: use `docker compose exec keycloak` or curl `http://127.0.0.1:8080` with `Host: auth.playos.dev` |
