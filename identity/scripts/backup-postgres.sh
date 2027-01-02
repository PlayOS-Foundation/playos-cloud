#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Back up the identity + cloud-service databases (Sprint 27/103/109/120).
# Writes timestamped mode-600 SQL dumps to PLAYOS_BACKUP_DIR (default
# /var/backups/playos-identity), keeps the newest PLAYOS_BACKUP_KEEP (default 14)
# per database, and snapshots the current dumps + identity/.env + marketplace
# store key into an encrypted restic repository (offsite when configured,
# otherwise a local encrypted restic repo) with retention. Never prints secrets.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
load_defaults

BACKUP_DIR="${PLAYOS_BACKUP_DIR:-/var/backups/playos-identity}"
KEEP="${PLAYOS_BACKUP_KEEP:-14}"
case "$KEEP" in ''|*[!0-9]*) echo "error: PLAYOS_BACKUP_KEEP must be numeric" >&2; exit 2 ;; esac

umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

backup_db() {
    local db="$1"
    local out="$BACKUP_DIR/${db}-${stamp}.sql"
    compose exec -T postgres pg_dump -U keycloak --no-owner --no-privileges "$db" > "$out.tmp"
    mv "$out.tmp" "$out"
    chmod 600 "$out"
    echo "backup: $out ($(wc -c < "$out") bytes)"
}

# Discover identity + every PlayOS service database (playos_*).
mapfile -t dbs < <(
    compose exec -T postgres psql -U keycloak -d postgres -tAc \
        "SELECT datname FROM pg_database WHERE datname IN ('keycloak','playos_account') OR datname LIKE 'playos\\_%' ORDER BY datname" \
        | tr -d '\r' | sed '/^$/d'
)
if [ "${#dbs[@]}" -eq 0 ]; then
    echo "error: no databases discovered" >&2
    exit 1
fi

for db in "${dbs[@]}"; do
    backup_db "$db"
done

# Prune old dumps per database (keep newest KEEP).
for db in "${dbs[@]}"; do
    ls -1t "$BACKUP_DIR/${db}-"*.sql 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
        rm -f "$old"
        echo "pruned: $old"
    done
done

# ── encrypted restic snapshot: current dumps + .env + marketplace store key ─
offsite_configured=false
restic_repo="${PLAYOS_BACKUP_OFFSITE_REPOSITORY:-}"
if [ -n "$restic_repo" ]; then
    offsite_configured=true
else
    restic_repo="$BACKUP_DIR/restic-repo"
fi
passfile="${PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE:-/root/.playos-backup-password}"

if ! command -v restic >/dev/null 2>&1; then
    if [ "$offsite_configured" = true ]; then
        echo "error: PLAYOS_BACKUP_OFFSITE_REPOSITORY is set but restic is not installed" >&2
        exit 1
    fi
    echo "warn: restic not installed; encrypted snapshot skipped (local SQL dumps are still present)" >&2
    exit 0
fi

if [ ! -r "$passfile" ]; then
    if [ "$offsite_configured" = true ]; then
        echo "error: restic password file '$passfile' is missing/unreadable (offsite configured)" >&2
        exit 1
    fi
    echo "warn: restic password file '$passfile' is missing/unreadable; encrypted snapshot skipped" >&2
    exit 0
fi

export RESTIC_REPOSITORY="$restic_repo"
export RESTIC_PASSWORD_FILE="$passfile"
if ! restic cat config >/dev/null 2>&1; then
    mkdir -p "$(dirname "$restic_repo")" 2>/dev/null || true
    restic init >/dev/null
    echo "restic: initialized repository ($([ "$offsite_configured" = true ] && echo offsite || echo local))"
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/playos-backup.XXXXXX")"
cleanup_stage() { rm -rf "$stage"; }
trap cleanup_stage EXIT

for db in "${dbs[@]}"; do
    cp -p "$BACKUP_DIR/${db}-${stamp}.sql" "$stage/${db}-${stamp}.sql"
done
if [ -f "$IDENTITY_DIR/.env" ]; then
    cp -p "$IDENTITY_DIR/.env" "$stage/env"
fi
store_key="${PLAYOS_MARKETPLACE_STORE_KEY_PATH:-$IDENTITY_DIR/marketplace/store-key.sec}"
if [ -f "$store_key" ]; then
    cp -p "$store_key" "$stage/store-key.sec"
fi

restic backup --quiet --tag playos-identity --tag "$stamp" "$stage"
restic forget --quiet --tag playos-identity \
    --keep-daily "${PLAYOS_BACKUP_OFFSITE_KEEP_DAILY:-7}" \
    --keep-weekly "${PLAYOS_BACKUP_OFFSITE_KEEP_WEEKLY:-4}" \
    --keep-monthly "${PLAYOS_BACKUP_OFFSITE_KEEP_MONTHLY:-3}" \
    --prune
rm -rf "$stage"
trap - EXIT
echo "restic: snapshot recorded ($([ "$offsite_configured" = true ] && echo "offsite: $restic_repo" || echo "local encrypted repo: $restic_repo; offsite not configured"))"
