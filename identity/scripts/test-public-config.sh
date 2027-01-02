#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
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
sv_line="$(grep -nF 'handle /api/v1/saves/*' "$caddy" | head -1 | cut -d: -f1 || true)"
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
if [ -n "$sv_line" ] && [ -n "$api_line" ] && [ "$sv_line" -lt "$api_line" ]; then
    ok "Caddyfile routes /api/v1/saves/* before /api/*"
else
    bad "Caddyfile must route /api/v1/saves/* before /api/*"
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

# Sprint 120: shared security-headers snippet imported by the public site(s).
if grep -q '^(playos_security_headers)' "$caddy" && grep -q 'import playos_security_headers' "$caddy"; then
    ok "Caddyfile defines and imports the playos_security_headers snippet"
else
    bad "Caddyfile missing the playos_security_headers snippet/import"
fi
if grep -qF '{$MARKETPLACE_DOMAIN:store.playos.dev}' "$caddy" \
    && [ "$(grep -c 'import playos_security_headers' "$caddy")" -ge 2 ] \
    && grep -q 'reverse_proxy marketplaced:8080' "$caddy"; then
    ok "Caddyfile serves the store site block with the security headers snippet"
else
    bad "Caddyfile missing the store.playos.dev site block/headers import/marketplaced route"
fi
if grep -q 'handle /robots.txt {' "$caddy" && grep -q 'handle /sitemap.xml {' "$caddy"; then
    ok "Caddyfile routes /robots.txt and /sitemap.xml to the store"
else
    bad "Caddyfile must route /robots.txt and /sitemap.xml to marketplaced"
fi
if grep -q 'handle /sw.js {' "$caddy"; then
    ok "Caddyfile routes /sw.js to the store"
else
    bad "Caddyfile must route /sw.js to marketplaced"
fi
for needle in     'Strict-Transport-Security'     'X-Content-Type-Options'     'X-Frame-Options'     'Referrer-Policy'     'Permissions-Policy'     '-Server'; do
    if grep -qF -- "$needle" "$caddy"; then
        ok "Caddyfile security headers include $needle"
    else
        bad "Caddyfile security headers missing $needle"
    fi
done

# Sprint 120: pinned exact image tags (no floating major/minor tags).
pins="$IDENTITY_DIR/versions.lock"
grep -qE '^KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:[0-9]+\.[0-9]+\.[0-9]+' "$pins" \
    && ok "versions.lock pins an exact Keycloak version" || bad "versions.lock Keycloak pin is not an exact version"
grep -qE '^CADDY_IMAGE=caddy:[0-9]+\.[0-9]+\.[0-9]+-alpine' "$pins" \
    && ok "versions.lock pins an exact Caddy alpine version" || bad "versions.lock Caddy pin is not an exact alpine version"
grep -qE '^POSTGRES_IMAGE=postgres:[0-9]+\.[0-9]+-alpine[0-9]' "$pins" \
    && ok "versions.lock pins an exact Postgres alpine version" || bad "versions.lock Postgres pin is floating (want X.Y-alpineZ)"

# ── .env.example public defaults ─────────────────────────────────────────
example="$IDENTITY_DIR/.env.example"
for expected in \
    'PROXY_DOMAIN=auth.playos.dev' \
    'PLAYOS_WEB_ORIGIN=https://auth.playos.dev' \
    'KC_HOSTNAME=https://auth.playos.dev' \
    'CADDYFILE=./proxy/Caddyfile' \
    'PLAYOS_TICKET_ISSUER=https://auth.playos.dev' \
    'PLAYOS_LEADERBOARDS_DB_PASSWORD=change-me-strong-leaderboards-db-password' \
    'PLAYOS_ACHIEVEMENTS_DB_PASSWORD=change-me-strong-achievements-db-password' \
    'PLAYOS_SAVES_DB_PASSWORD=change-me-strong-saves-db-password' \
    'MARKETPLACE_DOMAIN=store.playos.dev' \
    'PLAYOS_MARKETPLACE_DB_PASSWORD=change-me-strong-marketplace-db-password' \
    'PLAYOS_MARKETPLACE_PUBLIC_BASE_URL=https://store.playos.dev' \
    'PLAYOS_MARKETPLACE_STORE_ID=official' \
    'PLAYOS_MARKETPLACE_STORE_KEY_PATH=./marketplace/store-key.sec' \
    'PLAYOS_MARKETPLACE_ARCHITECTURES=x86_64' \
    'PLAYOS_WEB_MARKETPLACE_URL=http://marketplaced:8080' \
    'PLAYOS_WEB_MAX_UPLOAD_BYTES=1073741824' \
    'KC_AUTOMATION_CLIENT_ID=playos-automation' \
    'SMTP_HOST=' \
    'PLAYOS_BACKUP_OFFSITE_REPOSITORY='; do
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
  and .passwordPolicy == "length(12)"
  and .verifyEmail == false and .resetPasswordAllowed == false
  and .registrationAllowed == true and .sslRequired == "external"
  and .eventsEnabled == true and .adminEventsEnabled == true
  and .adminEventsDetailsEnabled == false
  and .smtpServer == {}
' "$tmpdir/rendered.json" >/dev/null \
    && ok "rendered realm hardening fields are present (no SMTP)" \
    || bad "rendered realm hardening fields missing/incorrect"

# Sprint 120: render with SMTP env -> verification/reset enabled, password NOT rendered.
PLAYOS_ENV_FILE=/dev/null \
PLAYOS_WEB_ORIGIN=https://auth.playos.dev \
REALM_NAME=playos PLAYOS_TENANT=playos REALM_DISPLAY_NAME=PlayOSUniverse \
SMTP_HOST=smtp.test SMTP_PORT=587 SMTP_USER=mailer SMTP_PASSWORD=super-secret-smtp-pass \
SMTP_FROM=no-reply@playos.dev SMTP_FROM_DISPLAY_NAME=PlayOS \
    "$SCRIPT_DIR/render-realm.sh" "$tmpdir/rendered-smtp.json" >/dev/null
if jq -e '
  .verifyEmail == true and .resetPasswordAllowed == true
  and .smtpServer.host == "smtp.test" and .smtpServer.port == "587"
  and .smtpServer.from == "no-reply@playos.dev"
  and (.smtpServer | has("password") | not)
' "$tmpdir/rendered-smtp.json" >/dev/null && ! grep -q 'super-secret-smtp-pass' "$tmpdir/rendered-smtp.json"; then
    ok "SMTP render enables verify/reset and excludes the password"
else
    bad "SMTP render fields incorrect or password leaked into rendered realm"
fi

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

# ── cloud definitions reconcile script (Sprint 136) ─────────────────────
sync_script="$IDENTITY_DIR/scripts/sync-cloud-defs.sh"
if [ -x "$sync_script" ] && bash -n "$sync_script" 2>/dev/null; then
    ok "sync-cloud-defs.sh exists and passes bash -n"
else
    bad "sync-cloud-defs.sh missing or invalid"
fi
if help_out="$("$sync_script" --help 2>&1)" \
    && printf '%s' "$help_out" | grep -q -- '--dry-run' \
    && printf '%s' "$help_out" | grep -q -- '--app' \
    && printf '%s' "$help_out" | grep -q -- '--tenant'; then
    ok "sync-cloud-defs.sh --help documents --dry-run/--app/--tenant"
else
    bad "sync-cloud-defs.sh --help is missing flags or failed"
fi
set +e
"$sync_script" --bogus >/dev/null 2>&1
bogus_rc=$?
"$sync_script" --tenant 'Bad Name' >/dev/null 2>&1
tenant_rc=$?
set -e
if [ "$bogus_rc" -eq 2 ] && [ "$tenant_rc" -eq 2 ]; then
    ok "sync-cloud-defs.sh rejects unknown arguments and invalid tenants"
else
    bad "sync-cloud-defs.sh argument validation (bogus=$bogus_rc tenant=$tenant_rc, expected 2)"
fi
if grep -q 'import-def' "$sync_script" && grep -q 'leaderboardd' "$sync_script" \
    && grep -q 'achievementd' "$sync_script"; then
    ok "sync-cloud-defs.sh imports definitions via leaderboardd/achievementd import-def"
else
    bad "sync-cloud-defs.sh does not call import-def for both services"
fi
if grep -q 'sync-cloud-defs.sh' "$IDENTITY_DIR/../docs/cloud-services-selfhost.md" \
    && grep -q 'sync-cloud-defs.sh' "$IDENTITY_DIR/../docs/identity-vps-deploy.md"; then
    ok "runbooks document sync-cloud-defs.sh"
else
    bad "selfhost or VPS runbook does not mention sync-cloud-defs.sh"
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "public config checks FAILED" >&2
    exit 1
fi
echo "public config checks OK"
