> **License:** see [`README.md`](README.md) `## License`, `LICENSE` and `NOTICE`/`THIRD_PARTY_NOTICES.md`.

# AGENTS.md — playos-cloud

Guidance for AI agents and contributors working in this repository.

## What this repository is

**Self-hostable** cloud services for PlayOS: accounts/identity, cloud saves,
achievements, leaderboards, analytics, crash reporting, and backend APIs.
Service contracts are specified in `playos-spec`; this repository implements
them.

The governing spec chapters now exist:

- **Part XV — PlayOSUniverse** → `playos-spec/src/playosuniverse.md`
  (identity model, device-code + on-device registration, token model, service
  roadmap P1–P6, self-hosting/tenancy, privacy rules).
- **Part XVI — Identity Backbone** → `playos-spec/src/identity-backbone.md`
  (OIDC contracts: realm, Admin/Player/Publisher roles, social IdPs, clients,
  token claims; Keycloak is the reference deployment).
- **Sprint 25 — PlayOSUniverse P1** → `playos-spec/src/sprints/Sprint-25.md`
  (accounts + registration + linking + scoped tickets, agent-ready; depends on
  Sprint 27).
- **Sprint 27 — Identity Backbone** → `playos-spec/src/sprints/Sprint-27.md`
  (Keycloak realm-as-code, roles, Google/GitHub/Discord/Facebook, `playos-web`
  + `playos-device` clients; precedes Sprint 25).
- Marketplace/entitlement contracts are Part XI–XIII; local profiles are
  Sprint 21.

## Golden rules

1. **Self-hostable by design.** Every hosted feature MUST have a documented
   self-hosted deployment. No feature may require a single central provider.
2. **Multi-tenant from the start.** A tenant is a store/community/OEM/org.
   Design data models and APIs with tenancy in mind.
3. **Spec first.** API shapes, entitlements, and behavior are specified in
   `playos-spec` before implementation. Cloud API versioning follows the spec.
4. **Local implementations for cloud features.** Where the Platform API exposes
   a cloud capability (e.g. cloud saves), there must be a local/offline path.
5. **Security & privacy.** Follow the trust, permissions, and privacy chapters;
   never log secrets; least-privilege by default.

## Suggested stack (reference, not mandated)

PostgreSQL, object storage (MinIO/S3-compatible), Redis, an auth server
(Keycloak/Authentik), and a backend in .NET/Go/Rust. Keep components swappable.

## Where things go

- Service code, deployment manifests, and API definitions live here.
- Cross-cutting platform behavior belongs in `playos-spec`, not here.
- The Sprint 27 identity reference deployment lives in `identity/` (Compose,
  realm template, render/apply/drift scripts, pinned `versions.lock`), with
  contract tests in `tests/identity/` and the self-host/LAN/public guide in
  `docs/identity-selfhost.md`. Sprint 103 public deployment (`auth.playos.dev`):
  `identity/proxy/Caddyfile` (single host, `/admin` + `/realms/master` blocked),
  `scripts/{public-preflight,update-public-origin,public-smoke,test-public-config}.sh`,
  and the `KEYCLOAK_ADMIN_BASE`/`KEYCLOAK_ADMIN_HOST` contract-test seam. The primary
  public deployment path is a single Hetzner Cloud VPS: `identity/deploy/hetzner-cloud-init.yaml`,
  `scripts/backup-postgres.sh`, and `docs/identity-vps-deploy.md`. The custom Keycloak login
  theme (`playos`, OpenXMB shell palette/typography) lives in `identity/keycloak/themes/playos`
  (Sprint 133 adds the Store portal sign-in seam: `PLAYOS_WEB_ALLOWED_NEXT_ORIGINS` +
  `PLAYOS_WEB_CORS_ORIGINS` env-gated allowlists in `internal/web/server.go`, exact-origin
  credentialed CORS on `/auth/session` + `/auth/logout`, and the `store.playos.dev` portal
  route handles in `identity/proxy/Caddyfile`).
  and is selected by the realm's `loginTheme`. Sprint 109 adds the cloud-service scaffold
  (`internal/cloudsvc` ticket verifier/JWKS cache, tenant middleware, rate limiter, JSON
  helpers, migrations, health/probe), `identity/scripts/init-cloud-db.sh`, the generic
  fresh-volume init hook, multi-database backup discovery and `docs/cloud-services-selfhost.md`.
  Sprint 110/111 add the P4 leaderboards and P5 achievements services
  (`cmd/leaderboardd`, `internal/leaderboards`, `api/leaderboards.yaml`,
  `Dockerfile.leaderboardd`, `cmd/achievementd`, `internal/achievements`,
  `api/achievements.yaml`, `Dockerfile.achievementd`, Compose/Caddy routes). Sprint 25 adds the Go account service
  (`cmd/accountd`, `internal/`, `api/openapi.yaml`), the C99 `daemon/`
  (`playos-account`), the TLS mock (`cmd/mock`) and daemon/account tests under
  `tests/`; see `docs/account-selfhost.md`. Sprint 118 adds the hosted marketplace: `marketplaced` service in `identity/docker-compose.yml`
(S120 hardened patterns, non-root 65532), `postgres` `PLAYOS_MARKETPLACE_DB_PASSWORD`
passthrough, `PLAYOS_MARKETPLACE_*`/`MARKETPLACE_DOMAIN` env in `.env.example`,
`store.playos.dev` Caddy site block importing `playos_security_headers`,
`identity/scripts/marketplace-smoke.sh`, updated `security-audit.sh` store/mount/keys
checks/tests/CI env, cloud-init `playos-marketplace` clone, and docs. `/srv/marketplace`
volume is owned 65532; store key `identity/marketplace/store-key.sec` owned 65532 mode 600.
Sprint 126 adds publisher self-service and release channels: accountd publisher
applications/approval with Keycloak `publisher` role grant (`internal/publisher`,
`/api/v1/publisher/*`, migration `0002_publisher_applications.sql`), BFF session
access/refresh token + realm roles and `/publisher` + `/publisher/api/*` proxy
(`internal/web/publisher.go`), the public `playos-cli` device-grant client and
`PLAYOS_ALLOWED_CLIENTS`/`PLAYOS_MARKETPLACE_CLIENTS` updates.
Sprint 120 hardens the public VPS/identity stack: exact patched image pins
(`quay.io/keycloak/keycloak:26.8.4`, `caddy:2.11.9-alpine`, `postgres:16.16-alpine3.24`),
non-root Go/marketplaced images, Compose hardening (`no-new-privileges`, `cap_drop`,
read-only rootfs/tmpfs, limits, `x-logging`), the shared Caddy
`(playos_security_headers)` snippet (import it in every public site block, including
S118's store site), SSH/cloud-init hardening, the master automation client +
`scripts/apply-hardening.sh` (`KC_AUTOMATION_CLIENT_ID/SECRET`; TOTP required action),
restic encrypted backups + `scripts/restore-drill.sh`, `SMTP_*`-gated email verification/
reset, and the read-only `scripts/security-audit.sh` (`--static` in CI). See
`docs/security-hardening.md` for the operator runbook. Never commit `.env`, rendered
  realms, exports, secrets, tickets, or generated signing keys.
