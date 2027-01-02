#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Public deployment preflight for the PlayOSUniverse identity stack (Sprint 103).
# Checks non-secret configuration, local port bindings, ACME prerequisites and
# optional DNS/WAN reachability. Never prints secret values.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

fail=0
warn=0
say()  { printf '  %s\n' "$*"; }
ok()   { printf 'ok   %s\n' "$*"; }
bad()  { printf 'FAIL %s\n' "$*" >&2; fail=1; }
warn() { printf 'warn %s\n' "$*"; warn=1; }

echo "== public identity preflight (Sprint 103) =="
echo "domain: ${PROXY_DOMAIN:-<unset>}  origin: ${PLAYOS_WEB_ORIGIN:-<unset>}  issuer: ${KC_HOSTNAME:-<unset>}"

# ── hostname / origin alignment ─────────────────────────────────────────
public_origin="https://${PROXY_DOMAIN}"
[ "$PLAYOS_WEB_ORIGIN" = "$public_origin" ] || bad "PLAYOS_WEB_ORIGIN ($PLAYOS_WEB_ORIGIN) must equal $public_origin"
[ "$KC_HOSTNAME" = "$public_origin" ] || bad "KC_HOSTNAME ($KC_HOSTNAME) must equal $public_origin"
case "$PROXY_DOMAIN" in
    ''|*.lan|localhost|127.*) bad "PROXY_DOMAIN must be a public hostname (got '${PROXY_DOMAIN:-}')" ;;
esac
[ "${PLAYOS_TICKET_ISSUER:-}" = "$public_origin" ] || bad "PLAYOS_TICKET_ISSUER must equal $public_origin"
case "${PLAYOS_TENANTS:-}" in
    *"${public_origin}/realms/"*) : ;;
    *) bad "PLAYOS_TENANTS must include the public issuer ${public_origin}/realms/<realm>" ;;
esac
[ "${CADDYFILE:-}" = "./proxy/Caddyfile" ] || bad "CADDYFILE must be ./proxy/Caddyfile for public ACME (got '${CADDYFILE:-}')"
case "${ACME_EMAIL:-}" in
    ''|you@example.com|*example.com) bad "ACME_EMAIL must be a real ACME mailbox" ;;
esac

# ── ports / bindings ────────────────────────────────────────────────────
case "${PROXY_HTTP_PORT:-}" in ''|*[!0-9]*) bad "PROXY_HTTP_PORT must be numeric (got '${PROXY_HTTP_PORT:-}')" ;; esac
case "${PROXY_HTTPS_PORT:-}" in ''|*[!0-9]*) bad "PROXY_HTTPS_PORT must be numeric (got '${PROXY_HTTPS_PORT:-}')" ;; esac
[ "${PROXY_HTTP_PORT:-}" != "${PROXY_HTTPS_PORT:-}" ] || bad "PROXY_HTTP_PORT and PROXY_HTTPS_PORT must differ"
[ "${KEYCLOAK_BIND:-}" = "127.0.0.1" ] || bad "KEYCLOAK_BIND must stay 127.0.0.1 (got '${KEYCLOAK_BIND:-}')"
if [ "${PROXY_HTTP_PORT:-}" != "80" ] || [ "${PROXY_HTTPS_PORT:-}" != "443" ]; then
    warn "Caddy host ports are ${PROXY_HTTP_PORT:-?}/${PROXY_HTTPS_PORT:-?}; forward router WAN TCP 80 -> 192.168.0.147:${PROXY_HTTP_PORT:-?} and WAN TCP 443 -> 192.168.0.147:${PROXY_HTTPS_PORT:-?}"
fi
if command -v ss >/dev/null 2>&1; then
    if [ "${PROXY_HTTP_PORT:-}" = "80" ] && ss -Hltn "( sport = :80 )" 2>/dev/null | grep -q .; then
        warn "host port 80 is already in use (e.g. nginx); use another PROXY_HTTP_PORT and map router WAN 80 to it, or stop the conflicting service"
    fi
    if [ "${PROXY_HTTPS_PORT:-}" = "443" ] && ss -Hltn "( sport = :443 )" 2>/dev/null | grep -q .; then
        warn "host port 443 is already in use; use another PROXY_HTTPS_PORT and map router WAN 443 to it, or stop the conflicting service"
    fi
fi
say "Caddy host ports ${PROXY_HTTP_PORT:-?}/${PROXY_HTTPS_PORT:-?} checked"

# ── required secrets / placeholders ─────────────────────────────────────
check_secret_set() {
    local key="$1" placeholder="$2"
    local value="${!key:-}"
    if [ -z "$value" ]; then
        bad "$key is empty"
        return
    fi
    case "$value" in
        *change-me*|*REPLACE_WITH*)
            bad "$key still contains a placeholder (set a real value in identity/.env; value not shown)" ;;
        *)
            if [ -n "$placeholder" ] && [ "$value" = "$placeholder" ]; then
                bad "$key still contains a placeholder (value not shown)"
            else
                ok "$key is set"
            fi ;;
    esac
}
check_secret_set KC_DB_PASSWORD change-me-strong-db-password
check_secret_set ACCOUNT_DB_PASSWORD change-me-strong-account-db-password
check_secret_set ACCOUNTD_CLIENT_SECRET change-me-strong-accountd-secret
check_secret_set PLAYOS_WEB_SESSION_KEY ""
check_secret_set PLAYOS_TICKET_KEYS '{"k1":"REPLACE_WITH_BASE64URL_32_BYTE_SEED"}'
if [ -n "${KC_ADMIN_USERNAME:-}" ] && [ -n "${KC_ADMIN_PASSWORD:-}" ]; then
    ok "dedicated KC_ADMIN_* credentials are configured"
else
    warn "KC_ADMIN_* not set; scripts will use KC_BOOTSTRAP_ADMIN_* (rotate/disable the bootstrap admin before going public)"
fi
[ "${PLAYOS_REGISTER_RATE_LIMIT:-0}" != "0" ] || warn "PLAYOS_REGISTER_RATE_LIMIT=0 disables account registration rate limiting"

if [ -n "${KC_AUTOMATION_CLIENT_ID:-}" ] && [ -n "${KC_AUTOMATION_CLIENT_SECRET:-}" ]; then
    ok "KC_AUTOMATION_* service-account credentials are configured"
else
    warn "KC_AUTOMATION_* not set; run apply-hardening.sh after setting the master automation client"
fi
if [ -n "${PLAYOS_BACKUP_OFFSITE_REPOSITORY:-}" ]; then
    ok "offsite restic repository is configured"
    [ -r "${PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE:-/root/.playos-backup-password}" ] \
        && ok "restic password file is readable" \
        || bad "PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE is not readable"
else
    warn "PLAYOS_BACKUP_OFFSITE_REPOSITORY is unset; backups stay in the local encrypted restic repo until configured"
fi
if [ -n "${SMTP_HOST:-}" ] || [ -n "${SMTP_FROM:-}" ]; then
    [ -n "${SMTP_HOST:-}" ] && [ -n "${SMTP_FROM:-}" ] \
        && ok "SMTP_HOST/SMTP_FROM configured (verifyEmail/resetPasswordAllowed enabled on apply)" \
        || bad "set both SMTP_HOST and SMTP_FROM (or neither) for email verification"
    if [ "${SMTP_AUTH:-true}" = "true" ] && [ -z "${SMTP_PASSWORD:-}" ]; then
        bad "SMTP_AUTH=true but SMTP_PASSWORD is empty"
    fi
else
    warn "SMTP not configured; verifyEmail/resetPasswordAllowed stay disabled (operator action)"
fi

if [ "${SKIP_NETWORK:-0}" != "1" ]; then
    # ── DNS / WAN / CGNAT advisory ──────────────────────────────────────
    if getent hosts "$PROXY_DOMAIN" >/dev/null 2>&1; then
        resolved="$(getent hosts "$PROXY_DOMAIN" | awk '{print $1}' | sort -u | tr '\n' ' ')"
        ok "DNS $PROXY_DOMAIN -> ${resolved% }"
    else
        warn "DNS $PROXY_DOMAIN does not resolve yet; create the A record -> home WAN IPv4"
    fi
    if command -v curl >/dev/null 2>&1; then
        external="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
        if [ -n "$external" ]; then
            say "external IPv4: $external (compare with router WAN address and the DNS A record)"
            case "$external" in
                10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*)
                    warn "external address looks private/CGNAT; router port forwarding will not work (use a tunnel fallback)"
                    ;;
            esac
        else
            warn "could not determine external IPv4 (offline or DNS failure)"
        fi
    fi
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "preflight FAILED ($fail failure(s)); fix the failures above before cutover" >&2
    exit 1
fi
echo "preflight OK ($warn warning(s))"
