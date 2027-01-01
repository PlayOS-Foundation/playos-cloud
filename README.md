# playos-cloud
Self-hostable cloud services for PlayOS, including accounts, cloud saves, achievements, leaderboards, analytics, and backend APIs.

## Identity backbone (Sprint 27)

The reference self-hosted identity stack lives in `identity/`: Keycloak 26.1 +
PostgreSQL behind Caddy, with the `playos` realm stored as code
(`identity/realm/playos-realm.json`), secret injection from `.env`, a drift check,
and contract tests.

```sh
cd identity
cp .env.example .env    # edit secrets and hostnames
./scripts/apply-realm.sh
./scripts/check-drift.sh
./scripts/run-tests.sh
```

See `docs/identity-selfhost.md` for environment variables, LAN-only mode with
the internal CA, social IdPs, realm-per-tenant copies, backup/upgrade, and CI.

## Account layer (Sprint 25)

The PlayOSUniverse P1 account service (`cmd/accountd`) and on-device daemon
(`daemon/`) implement linking, sealed token storage and scoped Ed25519 tickets
on top of the S27 identity stack. See `api/openapi.yaml` and
`docs/account-selfhost.md`.

## BFF page browser checks (Sprint 144)

`tools/webtest/` is a dev/CI-only Playwright package that smoke-tests and axe-audits the
signed-out BFF pages (`/activate` device-link form and `/publisher` apply card). It needs a
running `cmd/web` and skips when `BFF_URL` is unset:

```sh
go build -o /tmp/playos-web ./cmd/web
PLAYOS_WEB_ISSUER=https://auth.example.test/realms/playos \
PLAYOS_WEB_REDIRECT_URL=http://127.0.0.1:18080/auth/callback \
PLAYOS_WEB_SITE_DIR=../playos-foundation/site \
PLAYOS_WEB_ADDR=127.0.0.1:18080 PLAYOS_WEB_SESSION_KEY=webtest \
  /tmp/playos-web &
cd tools/webtest && npm ci && npx playwright install chromium
BFF_URL=http://127.0.0.1:18080 npx playwright test
```

The `web-pages` job in `.github/workflows/account.yml` runs the same suite with the
`playos-foundation` site checked out under `playos-foundation/`.
