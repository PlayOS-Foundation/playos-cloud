# Copilot instructions — playos-cloud

Self-hostable PlayOS cloud services (accounts, cloud saves, achievements,
leaderboards, analytics). Contracts are in
[`playos-spec`](https://github.com/PlayOS-Foundation/playos-spec) (Part XI).
Also read `AGENTS.md`.

## Rules for changes here

1. **Self-hostable by design** — every hosted feature has a self-hosted path.
2. **Multi-tenant** — tenant = store/community/OEM/org.
3. **Spec first** — API shapes and versioning are specified in `playos-spec`.
4. **Local fallback** for cloud capabilities exposed by the Platform API.
5. **Security & privacy** — never log secrets; least privilege.
