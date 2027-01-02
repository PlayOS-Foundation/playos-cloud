#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# sync-cloud-defs.sh — reconcile cloud leaderboard/achievement definitions from the
# published marketplace catalog into leaderboardd/achievementd (Sprint 136).
#
# Reads the latest published version of every app_id in playos_marketplace.packages
# and, for each title whose manifest declares `leaderboards` or `achievements`,
# imports the definitions with the admin CLI inside a throwaway container:
#
#   leaderboardd  import-def --tenant <tenant> --title <app> --manifest <file>
#   achievementd  import-def --tenant <tenant> --title <app> --manifest <file>
#
# Definitions are keyed by (tenant, title) and upserted idempotently; a board whose
# score_type/order/min/max changed on an existing id fails the import (reported,
# non-zero exit). Titles without cloud definitions are skipped.
#
# Usage: sync-cloud-defs.sh [--dry-run] [--app <app-id>] [--tenant <tenant>]
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
    cat <<'USAGE'
Usage: sync-cloud-defs.sh [--dry-run] [--app <app-id>] [--tenant <tenant>]

Reconcile cloud leaderboard/achievement definitions from the latest published
catalog package of every title into leaderboardd/achievementd.

  --dry-run        print the plan; do not start containers
  --app <id>       only reconcile one app id
  --tenant <name>  tenant for the definitions (default: PLAYOS_TENANT or playos)
  -h, --help       show this help

Run with the identity stack up (uses the lib.sh compose helper). Re-run after a
package is published or a manifest is fixed; the service rejects submissions to
titles/boards without definitions (404 unknown_title).
USAGE
}

DRY_RUN=0
APP_FILTER=""
TENANT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --app)
            [ $# -ge 2 ] || { echo "error: --app needs a value" >&2; exit 2; }
            APP_FILTER="$2"
            shift 2
            ;;
        --app=*)
            APP_FILTER="${1#*=}"
            shift
            ;;
        --tenant)
            [ $# -ge 2 ] || { echo "error: --tenant needs a value" >&2; exit 2; }
            TENANT="$2"
            shift 2
            ;;
        --tenant=*)
            TENANT="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

load_env
load_defaults

TENANT="${TENANT:-${PLAYOS_TENANT:-playos}}"
case "$TENANT" in
    ''|*[!a-z0-9._-]*)
        echo "error: invalid tenant name: $TENANT (allowed [a-z0-9._-])" >&2
        exit 2
        ;;
esac
if [ -n "${PLAYOS_TENANTS:-}" ]; then
    case ",${PLAYOS_TENANTS}," in
        *",${TENANT}="*) ;;
        *)
            echo "error: tenant $TENANT is not in PLAYOS_TENANTS" >&2
            exit 2
            ;;
    esac
fi
if [ -n "$APP_FILTER" ]; then
    case "$APP_FILTER" in
        ''|*[!a-z0-9._-]*)
            echo "error: invalid app id: $APP_FILTER (allowed [a-z0-9._-])" >&2
            exit 2
            ;;
    esac
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/playos-cloud-defs.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
chmod 0755 "$TMP_DIR"
manifest_file="$TMP_DIR/manifest.json"

# Latest published version per app id, with cloud definition counts. The version
# ordering is done in the shell with sort -V (dotted numeric compare, mirroring
# the marketplace worker / catalog collapse).
rows="$(compose exec -T postgres psql -U keycloak -d playos_marketplace -tA -F $'\t' -c "
    SELECT app_id, version,
           jsonb_array_length(CASE WHEN jsonb_typeof(manifest->'leaderboards') = 'array'
                                   THEN manifest->'leaderboards' ELSE '[]'::jsonb END),
           jsonb_array_length(CASE WHEN jsonb_typeof(manifest->'achievements') = 'array'
                                   THEN manifest->'achievements' ELSE '[]'::jsonb END)
    FROM packages WHERE status = 'published'
    ORDER BY app_id, version" | tr -d '\r')"

declare -A best_version=() best_boards=() best_ach=()
while IFS=$'\t' read -r app ver boards ach; do
    [ -n "$app" ] || continue
    case "$app" in ''|*[!a-z0-9._-]*) echo "warning: skipping invalid app id: $app" >&2; continue ;; esac
    case "$ver" in ''|*[!A-Za-z0-9._+-]*) echo "warning: skipping invalid version: $app $ver" >&2; continue ;; esac
    cur="${best_version[$app]:-}"
    if [ -z "$cur" ] || [ "$(printf '%s\n%s\n' "$cur" "$ver" | sort -V | tail -n 1)" = "$ver" ]; then
        best_version[$app]="$ver"
        best_boards[$app]="$boards"
        best_ach[$app]="$ach"
    fi
done <<<"$rows"

titles=0
skipped=0
failed=0

for app in $(printf '%s\n' "${!best_version[@]}" | LC_ALL=C sort); do
    if [ -n "$APP_FILTER" ] && [ "$app" != "$APP_FILTER" ]; then
        continue
    fi
    ver="${best_version[$app]}"
    boards="${best_boards[$app]:-0}"
    ach="${best_ach[$app]:-0}"
    if [ "$boards" -eq 0 ] && [ "$ach" -eq 0 ]; then
        echo "skip   $app $ver: no leaderboards or achievements"
        skipped=$((skipped + 1))
        continue
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "plan   $app $ver: leaderboards=$boards achievements=$ach (tenant=$TENANT)"
        titles=$((titles + 1))
        continue
    fi

    manifest="$(compose exec -T postgres psql -U keycloak -d playos_marketplace -tA -c \
        "SELECT manifest::text FROM packages WHERE app_id = '$app' AND version = '$ver'" | tr -d '\r')"
    if [ -z "$manifest" ] || ! printf '%s' "$manifest" | jq -e . >/dev/null 2>&1; then
        echo "FAIL   $app $ver: manifest is missing or not valid JSON" >&2
        failed=$((failed + 1))
        continue
    fi
    printf '%s' "$manifest" > "$manifest_file"
    chmod 0644 "$manifest_file"

    title_failed=0
    if [ "$boards" -gt 0 ]; then
        if ! out="$(compose run --rm --no-deps -T \
            -v "$manifest_file:/tmp/playos-manifest.json:ro" \
            leaderboardd import-def --tenant "$TENANT" --title "$app" \
            --manifest /tmp/playos-manifest.json 2>&1)"; then
            echo "FAIL   $app $ver: leaderboardd import-def failed" >&2
            printf '%s\n' "$out" >&2
            title_failed=1
        fi
    fi
    if [ "$ach" -gt 0 ]; then
        if ! out="$(compose run --rm --no-deps -T \
            -v "$manifest_file:/tmp/playos-manifest.json:ro" \
            achievementd import-def --tenant "$TENANT" --title "$app" \
            --manifest /tmp/playos-manifest.json 2>&1)"; then
            echo "FAIL   $app $ver: achievementd import-def failed" >&2
            printf '%s\n' "$out" >&2
            title_failed=1
        fi
    fi
    rm -f "$manifest_file"
    if [ "$title_failed" -ne 0 ]; then
        failed=$((failed + 1))
        continue
    fi
    echo "ok     $app $ver: leaderboards=$boards achievements=$ach (tenant=$TENANT)"
    titles=$((titles + 1))
done

if [ -n "$APP_FILTER" ] && [ "$titles" -eq 0 ] && [ "$skipped" -eq 0 ] && [ "$failed" -eq 0 ]; then
    echo "error: no published package found for app $APP_FILTER" >&2
    exit 1
fi

if [ "$DRY_RUN" = "1" ]; then
    echo "summary: dry-run titles=$titles skipped=$skipped (tenant=$TENANT)"
else
    echo "summary: titles=$titles skipped=$skipped failed=$failed (tenant=$TENANT)"
fi
[ "$failed" -eq 0 ]
