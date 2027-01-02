#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Render -> export live realm -> normalize -> diff. Fails on drift.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

"$SCRIPT_DIR/render-realm.sh" >/dev/null

mkdir -p "$IDENTITY_DIR/realm/export"
# Keycloak's container runs as uid 1000; CI runners often use another uid, so
# make the bind-mounted export directory writable by the container user.
chmod 0777 "$IDENTITY_DIR/realm/export" 2>/dev/null || true
rm -f "$IDENTITY_DIR/realm/export/playos-realm.json"

export_log="$(mktemp)"
if ! compose --profile tools run --rm --no-deps keycloak-tools \
        export --realm "$REALM_NAME" --dir /export --users skip >"$export_log" 2>&1; then
    echo "error: keycloak-tools export failed:" >&2
    tail -80 "$export_log" >&2
    rm -f "$export_log"
    exit 1
fi
rm -f "$export_log"

rendered_norm="$(mktemp)"
exported_norm="$(mktemp)"
diff_out="$(mktemp)"
trap 'rm -f "$rendered_norm" "$exported_norm" "$diff_out"' EXIT

jq -S -f "$SCRIPT_DIR/filter-realm.jq" "$IDENTITY_DIR/realm/rendered/playos-realm.json" > "$rendered_norm"
jq -S -f "$SCRIPT_DIR/filter-realm.jq" "$IDENTITY_DIR/realm/export/playos-realm.json" > "$exported_norm"

if diff -u "$rendered_norm" "$exported_norm" > "$diff_out"; then
    echo "no drift: live realm '$REALM_NAME' matches the rendered template"
else
    echo "DRIFT detected between the rendered realm template and the live realm:" >&2
    head -200 "$diff_out" >&2
    exit 1
fi
