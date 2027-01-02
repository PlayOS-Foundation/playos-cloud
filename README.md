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

## Publisher console BFF proxy (Sprint 147)

`internal/web/marketplace.go` proxies the `/publisher/api/marketplace/*` namespace to
`marketplaced` using the in-memory session token (`Authorization: Bearer`); the browser
never receives a token. Configure with `PLAYOS_WEB_MARKETPLACE_URL` (compose default
`http://marketplaced:8080`; empty → `503 unsupported`) and `PLAYOS_WEB_MAX_UPLOAD_BYTES`
(default `1073741824`). Uploads stream through `http.MaxBytesReader` + a 15-minute client
timeout; all mutating routes use the existing `sameOriginWrite` CSRF guard and role checks
(`publisher`/`admin` for packages/metadata, `admin` for audit). Tests:
`internal/web/marketplace_test.go`; Sprint 149 adds admin-only
`GET/PUT /publisher/api/marketplace/admin/featured` (featured list proxy) and the
`featured_update` audit kind, and the store host's Caddyfile routes `/sw.js` to
`marketplaced`; the local Compose rehearsal lives in
`identity/scripts/test-public-local.sh`; `/publisher/api/` fallbacks return JSON 405/404.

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

## License

Licensed under **AGPL-3.0-only** — see [`LICENSE`](LICENSE): at the repository root; `daemon/` is MIT (`daemon/LICENSE`); third-party components keep their own licenses — see THIRD_PARTY_NOTICES.md.

## Localization (Sprint 150)

The BFF-hosted `/activate` page and the sign-in error page are localized in
`internal/web/i18n.go` (`?lang=en|de`, the shared `playos.lang` cookie,
`Accept-Language`, English fallback; English stays the default). The Keycloak
PlayOS login theme carries `messages_en.properties` + `messages_de.properties`
and `locales=en,de` in `theme.properties`; `identity/scripts/check-keycloak-messages.sh`
checks key/placeholder parity and `locales=` completeness and runs in
`account.yml` and `identity.yml`.
