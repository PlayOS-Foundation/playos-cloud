# AGENTS.md — playos-cloud

Guidance for AI agents and contributors working in this repository.

## What this repository is

**Self-hostable** cloud services for PlayOS: accounts/identity, cloud saves,
achievements, leaderboards, analytics, crash reporting, and backend APIs.
Service contracts are specified in `playos-spec` (Part XI, Cloud and
Marketplace); this repository implements them.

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
