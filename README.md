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
