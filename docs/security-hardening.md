# Security hardening runbook — public identity/cloud VPS (Sprint 120)

This is the operator runbook for the 2026-12-27 VPS/Keycloak audit remediation. It
applies to the Hetzner Cloud VPS `playos-auth-01` (`2.31.11.15`) running the
`playos-identity` Compose stack from `/opt/playos-cloud/identity` and serving
`https://auth.playos.dev` (plus `https://store.playos.dev` once Sprint 118 lands). The
read-only audit gate is `identity/scripts/security-audit.sh` (`--static` runs in CI,
the full mode runs on the VPS). Never print or commit `.env` values, tokens or secrets.

## What changed

- **Pins:** Keycloak `26.8.4`, Caddy `2.11.9-alpine`, Postgres `16.16-alpine3.24`
  (`identity/versions.lock` + Compose defaults; exact tags, no floating `16-alpine`).
- **Host:** pending kernel/security updates were applied and the VPS rebooted; SSH is
  key-only with no X11/agent forwarding, `AllowTcpForwarding local` (the `ssh -L`
  admin tunnel still works), 3 auth tries, 30 s grace and client-alive keepalives;
  UFW allows only 22/80/443 (v4+v6); fail2ban guards SSH; unattended-upgrades installs
  security updates while automatic reboots remain off (the audit reports
  `/var/run/reboot-required`). SSH settings are persisted in
  `identity/deploy/hetzner-cloud-init.yaml`.
- **Keycloak:** dedicated master-realm automation client `playos-automation`
  (`client_credentials`, master `admin` role) powers scripts/tests; the dedicated admin
  has `CONFIGURE_TOTP`; master + `playos` realms have brute-force/password policy
  `length(12)` and audit events enabled (`adminEventsDetailsEnabled=false`); `admin`
  stays disabled; `admin-cli` direct grants are disabled after automation is proven;
  `playos-device` keeps its password grant because the S25 device password link
  requires it; `playos-accountd` keeps only `view-users` + `manage-users`.
- **Caddy:** one `(playos_security_headers)` snippet is imported by the auth site and
  the S118 `store.playos.dev` site block: HSTS (aligned with the realm
  `browserSecurityHeaders`), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy: camera=(), microphone=(), geolocation=()`, and `-Server`.
  Keycloak's realm CSP is preserved (no Caddy CSP override). `/admin`, `/admin/*`,
  `/realms/master`, `/realms/master/*` remain 404.
- **Containers:** every service (including `keycloak-tools` and, after S118,
  `marketplaced`) uses `no-new-privileges`, `cap_drop: ALL` with only tested
  `cap_add` (Postgres entrypoint caps; Caddy `NET_BIND_SERVICE`), read-only rootfs +
  tmpfs, memory/CPU/pids limits, healthchecks where image tools allow, and Compose
  `x-logging` rotation (10 MB × 5). The Go service images (playos-cloud accountd/web/
  leaderboardd/achievementd/savesd and playos-marketplace marketplaced) run as uid/gid 65532;
  `/srv/marketplace` is owned `65532:65532` (dirs 755) and the store-key seed is owned
  `65532:65532` mode 600 (dir `marketplace/` 700); `security-audit.sh` checks the
  separate ext4 mount, ownership and <80% usage (S118).
- **Backups:** every run of `backup-postgres.sh` keeps the local mode-600 SQL dumps
  (all `playos_*` + `keycloak`, 14 kept per DB) and snapshots the current dumps +
  `identity/.env` + `identity/marketplace/store-key.sec` into an encrypted
  restic repository (offsite when `PLAYOS_BACKUP_OFFSITE_REPOSITORY` is set, otherwise
  a local encrypted repo under `/var/backups/playos-identity/restic-repo`). Retention:
  7 daily / 4 weekly / 3 monthly. `restore-drill.sh` restores the latest snapshot into
  a throwaway Postgres container, validates the DBs + `.env`, removes it, and writes
  `/var/backups/playos-identity/restore-drill.ok`.
- **Email verification / password reset:** gated on the `SMTP_*` environment contract
  (see below). Disabled (`verifyEmail=false`/`resetPasswordAllowed=false`) until a
  real SMTP relay is configured and tested.

## Scripts and commands

```sh
cd /opt/playos-cloud/identity
./scripts/backup-postgres.sh            # dumps + encrypted restic snapshot
./scripts/apply-hardening.sh            # DRY_RUN=1 to preview; CONFIRM_HARDENING=1 to apply
./scripts/security-audit.sh             # full VPS audit (failures = non-zero)
./scripts/security-audit.sh --static    # repo-only checks (CI)
./scripts/restore-drill.sh              # throwaway restore drill of latest snapshot
```

Live scripts use `lib.sh:admin_token()`: it uses the `playos-automation` client
credentials when `KC_AUTOMATION_CLIENT_ID`/`KC_AUTOMATION_CLIENT_SECRET` are set in
`.env`, falling back to the bootstrap/admin password grant only while no automation
client exists. `apply-hardening.sh` is guarded by `CONFIRM_HARDENING=1` (or `DRY_RUN=1`),
does not delete users, and keeps the live `playos` realm in sync with the template so
`check-drift.sh` stays clean. Never run `apply-realm.sh` with `FORCE_REALM_IMPORT=1`
against a realm that already has users.

## Operator steps (may be gated when credentials/apps are not yet available)

1. **Admin TOTP enrollment.** `apply-hardening.sh` sets `CONFIGURE_TOTP` on the
   dedicated admin. On the next admin login (use an `ssh -L` local tunnel to the
   loopback Keycloak admin console), enroll an authenticator app and store the recovery
   codes offline; `security-audit.sh` reports a warning while enrollment is pending.
   Break-glass: keep the current SSH session, tunnel and Hetzner console available.
2. **SMTP (email verification + password reset).** Create an account with a real SMTP
   relay (e.g. a transactional provider). Set in `identity/.env` (never commit):
   `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`,
   optional `SMTP_FROM_DISPLAY_NAME`, `SMTP_STARTTLS` (true), `SMTP_SSL` (false),
   `SMTP_AUTH` (true). Then:

   ```sh
   ./scripts/backup-postgres.sh
   ./scripts/update-public-origin.sh      # only if origin/origin settings changed; optional
   ./scripts/apply-secrets.sh             # merges smtpServer + password, enables flags
   ./scripts/check-drift.sh
   ./scripts/public-smoke.sh https://auth.playos.dev
   ```

   `update-public-origin.sh` deliberately does not patch `smtpServer` (it would wipe
   the injected password); run `apply-secrets.sh` after any realm update. Test the
   registration verification email and a password reset for a disposable test account,
   then delete the test user through the Admin API. For local rehearsal, run a
   disposable `mailpit` container on the identity network and point `SMTP_HOST`/`SMTP_PORT`
   at it with `SMTP_AUTH=false` (the identity CI/test stack keeps SMTP unset).
3. **Offsite restic destination.** Create a Hetzner Storage Box SFTP account or an
   S3 bucket, keep credentials root-only, generate the restic password once
   (`openssl rand -hex 32 > /root/.playos-backup-password; chmod 600 ...`) and store it
   offline. Set `PLAYOS_BACKUP_OFFSITE_REPOSITORY` (e.g.
   `sftp:u123456@u123456.your-storagebox.de:/backups/playos-identity` or `s3:...`) in
   `.env`, run `./scripts/backup-postgres.sh`, verify with `restic snapshots` (set
   `RESTIC_REPOSITORY`/`RESTIC_PASSWORD_FILE` from the environment; never print the
   password), and run `./scripts/restore-drill.sh`. Until a destination is configured,
   the local encrypted restic repo still exists and the audit reports an offsite warning.
4. **Hetzner Cloud console:** confirm the Cloud Firewall allows only 22/80/443 and
   review automatic server backups. Note Hetzner Cloud Volumes do not support
   snapshots/backups; S118 package blobs at `/srv/marketplace` rely on Hetzner block
   replication, Postgres/restic backups of catalog metadata + store key, publisher
   re-upload, and (once configured) offsite restic/Storage Box sync of
   `/srv/marketplace/packages` — see `playos-marketplace/docs/vps-deploy.md`.

## Optional overrides

- `PLAYOS_BACKUP_DIR` (default `/var/backups/playos-identity`), `PLAYOS_BACKUP_KEEP` (14).
- `PLAYOS_BACKUP_OFFSITE_REPOSITORY`, `PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE`,
  `PLAYOS_BACKUP_OFFSITE_KEEP_DAILY/WEEKLY/MONTHLY` (7/4/3).
- `SMTP_*` as above; `KC_AUTOMATION_CLIENT_ID/SECRET`.
- `AUDIT_ORIGIN` to audit another origin; `PLAYOS_ENV_FILE` to point scripts at a test env.

## Verification after changes

```sh
./scripts/check-secrets.sh
./scripts/test-public-config.sh
./scripts/security-audit.sh --static
./scripts/public-smoke.sh https://auth.playos.dev
./scripts/security-audit.sh
```

`public-smoke.sh` now asserts the Caddy security headers, suppressed `Server` header,
admin/master denial and preserved Keycloak CSP on the login page. Device acceptance for
Sprint 120 is limited to confirming the existing linked account and registration/link
flow still work against `https://auth.playos.dev`; no OS image change is required.
