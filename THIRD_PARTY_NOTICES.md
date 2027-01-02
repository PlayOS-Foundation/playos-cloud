# Third-party notices — playos-cloud

PlayOS-authored server code is AGPL-3.0-only (root `LICENSE`); the on-device
`daemon/` component is MIT (`daemon/LICENSE`); see `NOTICE`. Third-party
components/dependencies keep their own licenses:

- **Monocypher** (`daemon/vendor/monocypher/`) — dual BSD-2-Clause OR CC0-1.0;
  see `daemon/vendor/monocypher/LICENCE.md` and SPDX headers.
- **jsmn** (`daemon/vendor/jsmn.h`) — MIT; Copyright (c) 2010 Serge Zaitsev
  (license text is in the header).
- **github.com/lib/pq v1.12.3** (Go module used by all services) — MIT;
  `THIRD_PARTY_LICENSES/libpq-LICENSE`.
- **Go standard library** — BSD-3-Clause (Go authors); linked into the static
  service binaries.
- **Runtime container base** — `alpine:3.20` with `ca-certificates` for the
  built service images (build-stage `golang:1.22-alpine` is not distributed):
  Alpine Linux base packages include BusyBox (GPL-2.0), musl libc (MIT) and
  ca-certificates (MPL-2.0). When distributing built service images, provide
  the corresponding source/license references from Alpine
  (https://alpinelinux.org/ and https://git.alpinelinux.org/) alongside this
  notice.
- **Keycloak login theme** (`identity/keycloak/themes/playos/login/`) — adapted
  from the Keycloak `keycloak.v2` theme (Apache-2.0; Copyright Red Hat /
  Keycloak authors); PlayOS customizations are AGPL-3.0-only like the rest of
  this repository. Apache-2.0 text: `THIRD_PARTY_LICENSES/Apache-2.0.txt`.
- **Fonts** in the Keycloak theme (`identity/keycloak/themes/playos/login/resources/fonts/`)
  — IBM Plex Sans (OFL) and Space Grotesk (OFL); license files are alongside
  the fonts. The PlayOS logo SVG is a reserved brand asset (see
  `TRADEMARKS.md` in `playos-foundation`).
- **Deployment stack** (`identity/docker-compose.yml`) references upstream
  images (Keycloak, PostgreSQL, Caddy, Mailpit, etc.) that keep their own
  licenses; this repository does not vendor those images.
- Development/test npm packages (`tools/webtest/node_modules`, not committed)
  are not distributed in production images.

The PlayOS name, logo and brand marks are not licensed by AGPL/MIT or any
third-party license here; see `playos-foundation/TRADEMARKS.md`.
