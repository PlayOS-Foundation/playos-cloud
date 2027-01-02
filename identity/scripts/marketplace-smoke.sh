#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Public hosted-marketplace smoke check (Sprint 118 + S133).
# Verifies https://store.playos.dev health, store metadata, signed catalog,
# the embedded player portal (/ / /app/<id> / 404), Caddy security headers/Server
# suppression, 404 fallback and TLS certificate.
# Usage: marketplace-smoke.sh [origin]
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
load_defaults

ORIGIN="${1:-https://${MARKETPLACE_DOMAIN:-store.playos.dev}}"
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

echo "== marketplace smoke: $ORIGIN =="

code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /tmp/mk-health.$$ -w '%{http_code}' "$ORIGIN/healthz" 2>/dev/null || echo 000)"
if [ "$code" = "200" ]; then ok "/healthz -> 200"; else bad "/healthz -> HTTP $code (expected 200)"; fi
rm -f "/tmp/mk-health.$$"

meta_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$meta_body" -w '%{http_code}' "$ORIGIN/api/v1/marketplace/store" 2>/dev/null || echo 000)"
if [ "$code" = "200" ] && jq -e '.ok == true and .store_id == "official" and (.public_key | type == "string" and length > 0) and (.catalog_url | type == "string" and endswith("/api/v1/marketplace/catalog.json"))' "$meta_body" >/dev/null 2>&1; then
    ok "/api/v1/marketplace/store -> 200 (store_id=$(jq -r .store_id "$meta_body"), public_key=$(jq -r .public_key "$meta_body"))"
    printf '     catalog_url=%s\n' "$(jq -r .catalog_url "$meta_body")"
else
    bad "/api/v1/marketplace/store returned HTTP $code or invalid metadata: $(head -c 200 "$meta_body")"
fi
rm -f "$meta_body"

cat_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$cat_body" -w '%{http_code}' "$ORIGIN/api/v1/marketplace/catalog.json" 2>/dev/null || echo 000)"
if [ "$code" = "200" ] && jq -e '.catalog_version == 1 and .store_id == "official" and (.items | type == "array") and (.signature | type == "string" and length > 0)' "$cat_body" >/dev/null 2>&1; then
    ok "/api/v1/marketplace/catalog.json -> 200 (signed, $(jq -r '.items | length' "$cat_body") item(s))"
else
    bad "/api/v1/marketplace/catalog.json returned HTTP $code or invalid catalog: $(head -c 200 "$cat_body")"
fi
rm -f "$cat_body"

for ch in beta dev; do
    ch_body="$(mktemp)"
    code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$ch_body" -w '%{http_code}' "$ORIGIN/api/v1/marketplace/catalog.json?channel=$ch" 2>/dev/null || echo 000)"
    if [ "$code" = "200" ] && jq -e '.catalog_version == 1 and .store_id == "official" and (.items | type == "array") and (.signature | type == "string" and length > 0)' "$ch_body" >/dev/null 2>&1; then
        ok "/api/v1/marketplace/catalog.json?channel=$ch -> 200 (signed, $(jq -r '.items | length' "$ch_body") item(s))"
    else
        bad "channel catalog ?channel=$ch returned HTTP $code or invalid catalog: $(head -c 200 "$ch_body")"
    fi
    rm -f "$ch_body"
done

bad_ch_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$bad_ch_body" -w '%{http_code}' "$ORIGIN/api/v1/marketplace/catalog.json?channel=bogus" 2>/dev/null || echo 000)"
if [ "$code" = "400" ] && grep -q 'invalid_channel' "$bad_ch_body"; then
    ok "invalid channel -> 400 invalid_channel"
else
    bad "invalid channel returned HTTP $code (expected 400 invalid_channel)"
fi
rm -f "$bad_ch_body"

audit_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$audit_body" -w '%{http_code}' "$ORIGIN/api/v1/marketplace/admin/audit" 2>/dev/null || echo 000)"
if [ "$code" = "401" ] && grep -q 'unauthorized' "$audit_body"; then
    ok "/api/v1/marketplace/admin/audit requires auth (HTTP 401)"
else
    bad "admin audit returned HTTP $code (expected 401 unauthorized)"
fi
rm -f "$audit_body"

portal_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -D "${portal_body}.hdrs" -o "$portal_body" -w '%{http_code}' "$ORIGIN/" 2>/dev/null || echo 000)"
if [ "$code" = "200" ] && grep -qi '^content-type:[[:space:]]*text/html' "${portal_body}.hdrs" \
    && grep -q 'PlayOS Store' "$portal_body" && grep -q 'assets/portal.js' "$portal_body"; then
    ok "portal / -> 200 text/html (PlayOS Store)"
else
    bad "portal / returned HTTP $code or is not the store portal: $(head -c 200 "$portal_body")"
fi
rm -f "$portal_body" "${portal_body}.hdrs"

code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN/assets/portal.css" 2>/dev/null || echo 000)"
if [ "$code" = "200" ]; then ok "portal /assets/portal.css -> 200"; else bad "portal /assets/portal.css -> HTTP $code"; fi

nf_body="$(mktemp)"
code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o "$nf_body" -w '%{http_code}' "$ORIGIN/app/com.example.nonexistent" 2>/dev/null || echo 000)"
if [ "$code" = "404" ] && grep -q 'Page not found' "$nf_body"; then
    ok "portal /app/<unknown> -> 404 themed page"
else
    bad "portal /app/<unknown> returned HTTP $code (expected 404 themed page)"
fi
rm -f "$nf_body"

code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN/api/v1/marketplace/nope" 2>/dev/null || echo 000)"
if [ "$code" = "404" ]; then ok "unknown API path -> 404"; else bad "unknown API path returned HTTP $code (expected 404)"; fi

for path in /admin/ /realms/master/.well-known/openid-configuration; do
    code="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN$path" 2>/dev/null || echo 000)"
    if [ "$code" = "404" ] || [ "$code" = "403" ]; then
        ok "$path denied/not-found (HTTP $code)"
    else
        bad "$path returned HTTP $code (expected 404/403)"
    fi
done

check_headers() {
    local label="$1" hdrs="$2"
    for pair in \
        'strict-transport-security:Strict-Transport-Security' \
        'x-content-type-options:X-Content-Type-Options' \
        'x-frame-options:X-Frame-Options' \
        'referrer-policy:Referrer-Policy' \
        'permissions-policy:Permissions-Policy'; do
        key="${pair%%:*}"; name="${pair##*:}"
        grep -qi "^${key}:" <<<"$hdrs" && ok "$label: $name present" || bad "$label: $name missing"
    done
    if grep -qi '^server:[[:space:]]*caddy' <<<"$hdrs"; then
        bad "$label: Server: Caddy header exposed"
    else
        ok "$label: Server header suppressed"
    fi
}
for path in /healthz /; do
    hdrs="$(curl -sS "${CURL_TLS[@]}" --max-time 15 -D - -o /dev/null "$ORIGIN$path" 2>/dev/null || true)"
    check_headers "store $path" "$hdrs"
done

if command -v openssl >/dev/null 2>&1; then
    OPENSSL_CA=()
    if [ -n "${SMOKE_CACERT:-}" ]; then OPENSSL_CA=(-CAfile "$SMOKE_CACERT"); fi
    if openssl s_client -connect "$HOST:$TLS_PORT" -servername "$HOST" -verify_return_error "${OPENSSL_CA[@]}" </dev/null >/dev/null 2>&1; then
        ok "TLS certificate verified for $HOST:$TLS_PORT"
    else
        bad "TLS certificate verification failed for $HOST:$TLS_PORT"
    fi
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "marketplace smoke FAILED" >&2
    exit 1
fi
echo "marketplace smoke OK"
