#!/usr/bin/env bash
# Host-only checks for the Sprint 103 public deployment configuration.
# Does not start containers or require .env secrets: renders with explicit
# environment values and inspects Caddyfile/template/output.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

fail=0
ok()  { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*" >&2; fail=1; }

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

# ── Caddyfile public hardening/single-host shape ─────────────────────────
caddy="$IDENTITY_DIR/proxy/Caddyfile"
if grep -qF '{$PROXY_DOMAIN} {' "$caddy"; then
    ok "Caddyfile serves a single public hostname"
else
    bad "Caddyfile is not a single-host public site block"
fi
if grep -q 'PLAYOS_WEB_DOMAIN' "$caddy"; then
    bad "public Caddyfile still references PLAYOS_WEB_DOMAIN"
else
    ok "public Caddyfile has no duplicate second-host site address"
fi
if grep -qE '@private_admin path .*?/admin' "$caddy" && grep -q 'respond "Not Found" 404' "$caddy"; then
    ok "Caddyfile blocks admin + master realm publicly"
else
    bad "Caddyfile does not block /admin and /realms/master"
fi
if grep -qE 'handle /admin|/admin/.*reverse_proxy' "$caddy"; then
    bad "Caddyfile still proxies /admin publicly"
else
    ok "no public /admin reverse_proxy handler"
fi

# ── .env.example public defaults ─────────────────────────────────────────
example="$IDENTITY_DIR/.env.example"
for expected in \
    'PROXY_DOMAIN=auth.playos.dev' \
    'PLAYOS_WEB_ORIGIN=https://auth.playos.dev' \
    'KC_HOSTNAME=https://auth.playos.dev' \
    'CADDYFILE=./proxy/Caddyfile' \
    'PLAYOS_TICKET_ISSUER=https://auth.playos.dev'; do
    if grep -qxF "$expected" "$example"; then
        ok ".env.example: $expected"
    else
        bad ".env.example missing '$expected'"
    fi
done

# ── render realm with the public origin ──────────────────────────────────
PLAYOS_ENV_FILE=/dev/null \
PLAYOS_WEB_ORIGIN=https://auth.playos.dev \
REALM_NAME=playos PLAYOS_TENANT=playos REALM_DISPLAY_NAME=PlayOSUniverse \
    "$SCRIPT_DIR/render-realm.sh" "$tmpdir/rendered.json" >/dev/null

jq -e '
  (.clients[] | select(.clientId=="playos-web")) as $w
  | ($w.redirectUris == ["https://auth.playos.dev/auth/callback"])
    and ($w.webOrigins == ["https://auth.playos.dev"])
' "$tmpdir/rendered.json" >/dev/null \
    && ok "rendered playos-web redirectUris/webOrigins contain only auth.playos.dev" \
    || bad "rendered playos-web redirect/web origins are not the public origin only"

jq -e '
  .bruteForceProtected == true and .failureFactor == 10
  and .passwordPolicy == "length(10)"
  and .verifyEmail == false and .resetPasswordAllowed == false
  and .registrationAllowed == true and .sslRequired == "external"
' "$tmpdir/rendered.json" >/dev/null \
    && ok "rendered realm hardening fields are present" \
    || bad "rendered realm hardening fields missing/incorrect"

echo
if [ "$fail" -ne 0 ]; then
    echo "public config checks FAILED" >&2
    exit 1
fi
echo "public config checks OK"
