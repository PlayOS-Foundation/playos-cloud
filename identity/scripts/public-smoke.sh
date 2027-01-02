#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Public identity smoke check (Sprint 103). Run from an off-LAN client (or with
# a temporary hosts entry on the host); proves DNS/TLS, public issuer, disabled
# admin/master routes and the BFF session endpoint.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
load_defaults

ORIGIN="${1:-${KC_HOSTNAME:-https://${PROXY_DOMAIN}}}"
ORIGIN="${ORIGIN%/}"
HOSTPORT="${ORIGIN#https://}"
HOSTPORT="${HOSTPORT%%/*}"
HOST="${HOSTPORT%%:*}"
TLS_PORT="${HOSTPORT##*:}"
if [ "$TLS_PORT" = "$HOSTPORT" ] || [ -z "$TLS_PORT" ]; then
    TLS_PORT=443
fi
CURL_TLS=()
if [ -n "${SMOKE_CACERT:-}" ]; then
    CURL_TLS=(--cacert "$SMOKE_CACERT")
fi

fail=0
ok()  { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*" >&2; fail=1; }

echo "== public identity smoke: $ORIGIN =="

check_security_headers() {
    local label="$1" hdrs="$2"
    grep -qi '^strict-transport-security:.*max-age=' <<<"$hdrs" \
        && ok "$label: HSTS present" || bad "$label: HSTS missing"
    grep -qi '^x-content-type-options:[[:space:]]*nosniff' <<<"$hdrs" \
        && ok "$label: nosniff present" || bad "$label: X-Content-Type-Options nosniff missing"
    grep -qi '^x-frame-options:[[:space:]]*SAMEORIGIN' <<<"$hdrs" \
        && ok "$label: X-Frame-Options SAMEORIGIN present" || bad "$label: X-Frame-Options SAMEORIGIN missing"
    grep -qi '^referrer-policy:' <<<"$hdrs" \
        && ok "$label: Referrer-Policy present" || bad "$label: Referrer-Policy missing"
    grep -qi '^permissions-policy:' <<<"$hdrs" \
        && ok "$label: Permissions-Policy present" || bad "$label: Permissions-Policy missing"
    if grep -qi '^server:[[:space:]]*caddy' <<<"$hdrs"; then
        bad "$label: Server: Caddy header still exposed"
    else
        ok "$label: Server header suppressed"
    fi
}


# Discovery + issuer/endpoints
disc="$(curl -fsS "${CURL_TLS[@]}" --max-time 20 "$ORIGIN/realms/${REALM_NAME}/.well-known/openid-configuration" 2>/dev/null)" \
    || { bad "discovery endpoint unreachable: $ORIGIN/realms/${REALM_NAME}/.well-known/openid-configuration"; disc=""; }
if [ -n "$disc" ]; then
    issuer="$(jq -r .issuer <<<"$disc")"
    auth="$(jq -r .authorization_endpoint <<<"$disc")"
    token="$(jq -r .token_endpoint <<<"$disc")"
    [ "$issuer" = "$ORIGIN/realms/${REALM_NAME}" ] \
        && ok "issuer=$issuer" \
        || bad "issuer '$issuer' != '$ORIGIN/realms/${REALM_NAME}'"
    case "$auth" in "$ORIGIN"/*) ok "authorization endpoint is public" ;; *) bad "authorization endpoint not public: $auth" ;; esac
    case "$token" in "$ORIGIN"/*) ok "token endpoint is public" ;; *) bad "token endpoint not public: $token" ;; esac
fi

# Admin console and master realm must not be reachable publicly.
for path in /admin/ /realms/master/.well-known/openid-configuration; do
    code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN$path" 2>/dev/null || echo 000)"
    if [ "$code" = "403" ] || [ "$code" = "404" ]; then
        ok "$path denied externally (HTTP $code)"
    else
        bad "$path is reachable externally (HTTP $code; expected 403/404)"
    fi
done

# Security headers (Sprint 120) on success + error responses.
hdrs="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -D - -o /dev/null "$ORIGIN/" 2>/dev/null || true)"
check_security_headers "site /" "$hdrs"
hdrs="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -D - -o /dev/null "$ORIGIN/realms/${REALM_NAME}/.well-known/openid-configuration" 2>/dev/null || true)"
check_security_headers "discovery" "$hdrs"
hdrs="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -D - -o /dev/null "$ORIGIN/admin/" 2>/dev/null || true)"
check_security_headers "admin 404" "$hdrs"

# Keycloak login page keeps its own CSP while receiving the Caddy headers.
if [ -n "${auth:-}" ]; then
    login_hdrs="$(curl -sS "${CURL_TLS[@]}" -G --max-time 20 -D - -o /dev/null \
        --data-urlencode 'client_id=playos-web' \
        --data-urlencode 'response_type=code' \
        --data-urlencode 'scope=openid' \
        --data-urlencode "redirect_uri=$ORIGIN/auth/callback" \
        --data-urlencode 'state=smoke' \
        --data-urlencode 'code_challenge=smoke01234567890123456789012345678901234567890' \
        --data-urlencode 'code_challenge_method=S256' \
        "$auth" 2>/dev/null || true)"
    if grep -qi '^content-security-policy:.*frame-ancestors' <<<"$login_hdrs"; then
        ok "Keycloak login page preserves realm CSP"
    else
        bad "Keycloak login page lost its realm CSP (or was unreachable)"
    fi
    check_security_headers "Keycloak login page" "$login_hdrs"
fi

# BFF session probe + site.
session="$(curl -fsS "${CURL_TLS[@]}" --max-time 15 "$ORIGIN/auth/session" 2>/dev/null || true)"
if jq -e '.enabled == true' >/dev/null 2>&1 <<<"$session"; then
    ok "/auth/session -> enabled"
else
    bad "/auth/session did not report enabled: ${session:-<empty>}"
fi
site_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN/" 2>/dev/null || echo 000)"
[ "$site_code" = "200" ] && ok "site / -> 200" || bad "site / -> HTTP $site_code"

# Publisher onboarding page + accountd publisher API auth gate (Sprint 126).
pub_body="$(mktemp)"
pub_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$pub_body" -w '%{http_code}' "$ORIGIN/publisher" 2>/dev/null || echo 000)"
if [ "$pub_code" = "200" ] && grep -q 'publisher-root' "$pub_body" && grep -q 'assets/publisher.js' "$pub_body"; then
    ok "/publisher -> 200 (publisher onboarding page)"
else
    bad "/publisher returned HTTP $pub_code or is not the publisher page"
fi
rm -f "$pub_body"
pub_api_body="$(mktemp)"
pub_api_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$pub_api_body" -w '%{http_code}' "$ORIGIN/api/v1/publisher/application" 2>/dev/null || echo 000)"
if [ "$pub_api_code" = "401" ] && grep -q 'unauthorized' "$pub_api_body"; then
    ok "/api/v1/publisher/application requires auth (HTTP 401)"
else
    bad "/api/v1/publisher/application returned HTTP $pub_api_code (expected 401 unauthorized)"
fi
rm -f "$pub_api_body"

# Leaderboards route is public but requires a game ticket (401 JSON without one).
lb_body="$(mktemp)"
lb_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$lb_body" -w '%{http_code}' \
    "$ORIGIN/api/v1/leaderboards/probe/none" 2>/dev/null || echo 000)"
if [ "$lb_code" = "401" ] && grep -q '"unauthenticated"' "$lb_body"; then
    ok "/api/v1/leaderboards/* requires a ticket (HTTP 401 JSON)"
else
    bad "/api/v1/leaderboards/* returned HTTP $lb_code (expected 401 unauthenticated)"
fi
rm -f "$lb_body"

# Achievements route is public but requires a game ticket (401 JSON without one).
ac_body="$(mktemp)"
ac_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$ac_body" -w '%{http_code}' \
    "$ORIGIN/api/v1/achievements/probe" 2>/dev/null || echo 000)"
if [ "$ac_code" = "401" ] && grep -q '"unauthenticated"' "$ac_body"; then
    ok "/api/v1/achievements/* requires a ticket (HTTP 401 JSON)"
else
    bad "/api/v1/achievements/* returned HTTP $ac_code (expected 401 unauthenticated)"
fi
rm -f "$ac_body"

# Cloud saves route is public but requires a game ticket (401 JSON without one).
sv_body="$(mktemp)"
sv_code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$sv_body" -w '%{http_code}' \
    "$ORIGIN/api/v1/saves/probe" 2>/dev/null || echo 000)"
if [ "$sv_code" = "401" ] && grep -q '"unauthenticated"' "$sv_body"; then
    ok "/api/v1/saves/* requires a ticket (HTTP 401 JSON)"
else
    bad "/api/v1/saves/* returned HTTP $sv_code (expected 401 unauthenticated)"
fi
rm -f "$sv_body"

# TLS certificate validity (public CA, matching hostname).
if command -v openssl >/dev/null 2>&1; then
    OPENSSL_CA=()
    if [ -n "${SMOKE_CACERT:-}" ]; then
        OPENSSL_CA=(-CAfile "$SMOKE_CACERT")
    fi
    cert="$(openssl s_client -connect "$HOST:$TLS_PORT" -servername "$HOST" </dev/null 2>/dev/null \
        | openssl x509 -noout -issuer -subject -dates 2>/dev/null || true)"
    if [ -n "$cert" ] && openssl s_client -connect "$HOST:$TLS_PORT" -servername "$HOST" -verify_return_error "${OPENSSL_CA[@]}" </dev/null >/dev/null 2>&1; then
        ok "TLS certificate verified for $HOST:$TLS_PORT"
        printf '%s\n' "$cert" | sed 's/^/     /'
    else
        bad "TLS certificate verification failed for $HOST:$TLS_PORT"
    fi
fi

# HTTP -> HTTPS redirect (skip with CHECK_HTTP=0, e.g. when port 80 is not bound on the test client path).
if [ "${CHECK_HTTP:-1}" != "0" ] && command -v curl >/dev/null 2>&1; then
    http_host="${HOST%%:*}"
    redirect="$(curl -sS --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' "http://$http_host/" 2>/dev/null || true)"
    case "$redirect" in
        30*" https://"*) ok "HTTP redirects to HTTPS ($redirect)" ;;
        *) bad "HTTP did not redirect to HTTPS ($redirect)" ;;
    esac
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "public smoke FAILED" >&2
    exit 1
fi
echo "public smoke OK"
