#!/usr/bin/env bash
# Back up both identity databases (Keycloak realm/users + PlayOS account DB).
# Writes timestamped SQL dumps to PLAYOS_BACKUP_DIR (default /var/backups/playos-identity)
# keeping the newest PLAYOS_BACKUP_KEEP (default 14). Never prints secrets.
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
