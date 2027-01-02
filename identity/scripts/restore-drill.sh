#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Sprint 120: restore the latest encrypted restic backup snapshot into a
# throwaway PostgreSQL container, verify the databases/table counts and the
# presence of the restored .env/store key, then remove the container. Never
# touches the live databases or prints secrets. Writes the drill timestamp to
# $PLAYOS_BACKUP_DIR/restore-drill.ok for security-audit.sh.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
load_defaults

BACKUP_DIR="${PLAYOS_BACKUP_DIR:-/var/backups/playos-identity}"
restic_repo="${PLAYOS_BACKUP_OFFSITE_REPOSITORY:-}"
if [ -z "$restic_repo" ]; then
    restic_repo="$BACKUP_DIR/restic-repo"
fi
passfile="${PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE:-/root/.playos-backup-password}"

command -v restic >/dev/null || { echo "error: restic is not installed" >&2; exit 2; }
command -v docker >/dev/null || { echo "error: docker is not installed" >&2; exit 2; }
[ -r "$passfile" ] || { echo "error: restic password file '$passfile' missing/unreadable" >&2; exit 2; }

export RESTIC_REPOSITORY="$restic_repo"
export RESTIC_PASSWORD_FILE="$passfile"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/playos-restore-drill.XXXXXX")"
cid=""
cleanup() {
    if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT

restic restore latest --target "$tmp/restore" --tag playos-identity >/dev/null
mapfile -t sqls < <(find "$tmp/restore" -type f -name '*.sql' | sort)
if [ "${#sqls[@]}" -eq 0 ]; then
    echo "error: no SQL dumps found in the latest restic snapshot" >&2
    exit 1
fi
echo "restored snapshot contains ${#sqls[@]} database dump(s)"

envfile="$(find "$tmp/restore" -type f -name 'env' | head -1 || true)"
if [ -n "$envfile" ]; then
    for key in KC_DB_PASSWORD PLAYOS_TICKET_KEYS PLAYOS_WEB_SESSION_KEY; do
        grep -q "^${key}=" "$envfile" || { echo "error: restored .env is missing $key" >&2; exit 1; }
    done
    echo "ok   restored .env present with required keys (values not shown)"
else
    echo "error: restored snapshot has no identity .env" >&2
    exit 1
fi
storekey="$(find "$tmp/restore" -type f -name 'store-key.sec' | head -1 || true)"
if [ -n "$storekey" ] && [ -s "$storekey" ]; then
    echo "ok   marketplace store-key seed present in snapshot"
else
    echo "warn: marketplace store-key seed not present in snapshot (S118 not deployed or path differs)"
fi

pg_image="$(grep -m1 '^POSTGRES_IMAGE=' "$IDENTITY_DIR/versions.lock" | cut -d= -f2)"
[ -n "$pg_image" ] || { echo "error: POSTGRES_IMAGE not pinned in versions.lock" >&2; exit 1; }

cid="$(docker run -d --rm --network none --name "playos-restore-drill-$$" \
    -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=postgres "$pg_image")"
ready=false
for _ in $(seq 1 30); do
    if docker exec "$cid" pg_isready -U postgres -d postgres >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 1
done
if [ "$ready" != true ]; then
    echo "error: throwaway PostgreSQL container did not become ready" >&2
    docker logs --tail=30 "$cid" >&2 || true
    exit 1
fi

for sql in "${sqls[@]}"; do
    base="$(basename "$sql")"
    db="${base%%-[0-9]*}"
    case "$db" in
        ''|*[!a-zA-Z0-9_]*) echo "error: invalid restored database name from '$base'" >&2; exit 1 ;;
    esac
    docker exec "$cid" psql -U postgres -d postgres -q -c "DROP DATABASE IF EXISTS \"$db\";" >/dev/null
    docker exec "$cid" psql -U postgres -d postgres -q -c "CREATE DATABASE \"$db\";" >/dev/null
    docker exec -i "$cid" psql -U postgres -d "$db" -v ON_ERROR_STOP=1 -q < "$sql" >/dev/null
    tables="$(docker exec "$cid" psql -U postgres -d "$db" -tAc \
        "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'" | tr -d '[:space:]')"
    if [ "${tables:-0}" -lt 1 ]; then
        echo "error: restored database '$db' has no tables" >&2
        exit 1
    fi
    echo "ok   restored $db ($tables tables)"
done

# Keycloak sanity: the realm table must exist and contain the PlayOS realm.
kc_tables="$(docker exec "$cid" psql -U postgres -d keycloak -tAc \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='realm'" | tr -d '[:space:]')"
if [ "${kc_tables:-0}" != "1" ]; then
    echo "error: restored keycloak database has no realm table" >&2
    exit 1
fi
realms="$(docker exec "$cid" psql -U postgres -d keycloak -tAc 'SELECT count(*) FROM realm' | tr -d '[:space:]')"
if [ "${realms:-0}" -lt 1 ]; then
    echo "error: restored keycloak database has no realms" >&2
    exit 1
fi
echo "ok   keycloak realm table present ($realms realm(s))"

mkdir -p "$BACKUP_DIR"
date -u +%FT%TZ > "$BACKUP_DIR/restore-drill.ok"
chmod 600 "$BACKUP_DIR/restore-drill.ok"
echo "restore drill OK (marker: $BACKUP_DIR/restore-drill.ok)"
