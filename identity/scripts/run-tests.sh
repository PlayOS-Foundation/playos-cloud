#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run the Sprint 27 identity contract tests against the configured stack.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

export KEYCLOAK_BASE="${KEYCLOAK_BASE:-http://localhost:${KEYCLOAK_PORT}}"
# Sprint 103: public deployments can keep discovery/browser flows on the public
# origin while admin API calls go to the host-local Keycloak listener with the
# public Host header (the public Caddyfile blocks /admin/*).
export KEYCLOAK_ADMIN_BASE="${KEYCLOAK_ADMIN_BASE:-}"
export KEYCLOAK_ADMIN_HOST="${KEYCLOAK_ADMIN_HOST:-}"
export REALM_NAME PLAYOS_TENANT

exec python3 "$REPO_DIR/tests/identity/test_contract.py" "$@"
