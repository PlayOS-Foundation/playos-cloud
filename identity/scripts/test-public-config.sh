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
lb_line="$(grep -nF 'handle /api/v1/leaderboards/*' "$caddy" | head -1 | cut -d: -f1 || true)"
ach_line="$(grep -nF 'handle /api/v1/achievements/*' "$caddy" | head -1 | cut -d: -f1 || true)"
api_line="$(grep -nF 'handle /api/*' "$caddy" | head -1 | cut -d: -f1 || true)"
if [ -n "$lb_line" ] && [ -n "$api_line" ] && [ "$lb_line" -lt "$api_line" ]; then
    ok "Caddyfile routes /api/v1/leaderboards/* before /api/*"
else
    bad "Caddyfile must route /api/v1/leaderboards/* before /api/*"
fi
if [ -n "$ach_line" ] && [ -n "$api_line" ] && [ "$ach_line" -lt "$api_line" ]; then
    ok "Caddyfile routes /api/v1/achievements/* before /api/*"
else
    bad "Caddyfile must route /api/v1/achievements/* before /api/*"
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
    'PLAYOS_TICKET_ISSUER=https://auth.playos.dev' \
    'PLAYOS_LEADERBOARDS_DB_PASSWORD=change-me-strong-leaderboards-db-password' \
    'PLAYOS_ACHIEVEMENTS_DB_PASSWORD=change-me-strong-achievements-db-password'; do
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

jq -e '.loginTheme == "playos"' "$tmpdir/rendered.json" >/dev/null \
    && ok "rendered realm uses the playos login theme" \
    || bad "rendered realm does not set loginTheme=playos"

# ── PlayOS login theme assets (OpenXMB palette) ──────────────────────────
theme_dir="$IDENTITY_DIR/keycloak/themes/playos/login"
for f in \
    theme.properties \
    template.ftl \
    footer.ftl \
    messages/messages_en.properties \
    resources/css/playos.css \
    resources/img/playos-logo.svg \
    resources/fonts/SpaceGrotesk-SemiBold.ttf \
    resources/fonts/SpaceGrotesk-Bold.ttf \
    resources/fonts/IBMPlexSans-Regular.ttf \
    resources/fonts/IBMPlexSans-Medium.ttf \
    resources/fonts/IBMPlexSans-SemiBold.ttf; do
    if [ -s "$theme_dir/$f" ]; then
        ok "theme asset: $f"
    else
        bad "theme asset missing: $f"
    fi
done
if grep -q '^parent=keycloak.v2$' "$theme_dir/theme.properties" && grep -q 'css/playos.css' "$theme_dir/theme.properties"; then
    ok "playos theme inherits keycloak.v2 and loads playos.css"
else
    bad "playos theme.properties must inherit keycloak.v2 and include css/playos.css"
fi
if grep -q 'playos-brand' "$theme_dir/template.ftl" && grep -q 'playos-logo.svg' "$theme_dir/template.ftl" && grep -q 'playos.css' "$theme_dir/theme.properties"; then
    ok "playos login template renders the PlayOS brand"
else
    bad "playos login template does not render the PlayOS brand"
fi
if grep -q 'playos-card' "$theme_dir/resources/css/playos.css" && grep -q 'Space Grotesk' "$theme_dir/resources/css/playos.css" && grep -q 'IBM Plex Sans' "$theme_dir/resources/css/playos.css"; then
    ok "playos.css uses the shell palette/typography tokens"
else
    bad "playos.css missing PlayOS shell styling"
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "public config checks FAILED" >&2
    exit 1
fi
echo "public config checks OK"
