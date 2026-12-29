#!/usr/bin/env bash
# Sprint 103 local public-stack rehearsal.
#
# Starts a disposable compose project (separate project/network/volumes/ports,
# dummy secrets, local TLS via Caddy's internal CA, origin https://auth.lvh.me:18443)
# that mirrors the public single-host deployment, runs the realm/update/tests/
# BFF flow, then tears everything down. Does not touch the live LAN stack.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    echo "error: docker compose is required for the local public rehearsal" >&2
    exit 2
fi
if ! command -v jq >/dev/null || ! command -v envsubst >/dev/null; then
    echo "error: jq and envsubst are required" >&2
    exit 2
fi
if ! getent hosts auth.lvh.me >/dev/null 2>&1 || ! getent hosts store.lvh.me >/dev/null 2>&1; then
    echo "error: auth.lvh.me and store.lvh.me must resolve to 127.0.0.1 (lvh.me DNS)" >&2
    exit 2
fi

HTTP_PORT=18080
HTTPS_PORT=18443
KC_PORT=18081
ORIGIN="https://auth.lvh.me:${HTTPS_PORT}"
ADMIN_HOST="auth.lvh.me:${HTTPS_PORT}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/playos-public-local.XXXXXX")"
cleanup() {
    set +e
    if [ "${KEEP_TEST_STACK:-0}" = "1" ]; then
        echo "KEEP_TEST_STACK=1: leaving stack running (TMP=$TMP)" >&2
        return
    fi
    if [ -f "$TMP/compose.yml" ]; then
        PLAYOS_ENV_FILE="$TMP/env" PLAYOS_IDENTITY_COMPOSE_FILE="$TMP/compose.yml" \
            compose down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    if [ -f "$TMP/rendered.backup" ]; then
        mkdir -p "$IDENTITY_DIR/realm/rendered"
        cp "$TMP/rendered.backup" "$IDENTITY_DIR/realm/rendered/playos-realm.json"
    elif [ -f "$IDENTITY_DIR/realm/rendered/playos-realm.json" ]; then
        rm -f "$IDENTITY_DIR/realm/rendered/playos-realm.json"
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

# Preserve any rendered realm for the live stack.
if [ -f "$IDENTITY_DIR/realm/rendered/playos-realm.json" ]; then
    cp "$IDENTITY_DIR/realm/rendered/playos-realm.json" "$TMP/rendered.backup"
fi

# ── disposable compose file (absolute paths, unique project/network) ─────
python3 - "$IDENTITY_DIR/docker-compose.yml" "$TMP/compose.yml" "$REPO_DIR" "$IDENTITY_DIR" "$TMP" <<'PY'
import sys
from pathlib import Path
src, dst, repo, identity, tmp = sys.argv[1:6]
t = Path(src).read_text()
t = t.replace("name: playos-identity", "name: playos-public-test")
t = t.replace("context: ../../playos-marketplace", f"context: {Path(repo).parent / 'playos-marketplace'}")
t = t.replace("context: ..", f"context: {repo}")
t = t.replace("./postgres/init", f"{identity}/postgres/init")
t = t.replace("./realm/rendered", f"{identity}/realm/rendered")
t = t.replace("./realm/export", f"{identity}/realm/export")
t = t.replace("./keycloak/themes/playos", f"{identity}/keycloak/themes/playos")
t = t.replace("      - /srv/marketplace:/srv/marketplace", f"      - {tmp}/marketplace-data:/srv/marketplace")
Path(dst).write_text(t)
PY

# Local public Caddyfile: same routes/blocking as the VPS file, internal CA.
sed 's/tls {\$ACME_EMAIL}/tls internal/' "$IDENTITY_DIR/proxy/Caddyfile" > "$TMP/Caddyfile"

web_session_key="$(openssl rand -hex 32)"
cat > "$TMP/env" <<EOF
PROXY_DOMAIN=auth.lvh.me
PLAYOS_WEB_ORIGIN=$ORIGIN
KC_HOSTNAME=$ORIGIN
CADDYFILE=$TMP/Caddyfile
ACME_EMAIL=local-public-test@example.com
KEYCLOAK_BIND=127.0.0.1
KEYCLOAK_PORT=$KC_PORT
PROXY_BIND=127.0.0.1
PROXY_HTTP_PORT=$HTTP_PORT
PROXY_HTTPS_PORT=$HTTPS_PORT
KC_PROXY_HEADERS=xforwarded
KC_DB_PASSWORD=local-public-db-password
KC_BOOTSTRAP_ADMIN_USERNAME=admin
KC_BOOTSTRAP_ADMIN_PASSWORD=local-public-admin-password
KC_AUTOMATION_CLIENT_ID=playos-automation
KC_AUTOMATION_CLIENT_SECRET=local-public-automation-secret
ACCOUNT_DB_PASSWORD=local-public-account-password
ACCOUNTD_CLIENT_SECRET=local-public-accountd-secret
PLAYOS_LEADERBOARDS_DB_PASSWORD=local-public-leaderboards-password
PLAYOS_ACHIEVEMENTS_DB_PASSWORD=local-public-achievements-password
PLAYOS_REGISTER_RATE_LIMIT=20
PLAYOS_TENANTS="playos=$ORIGIN/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs"
PLAYOS_ALLOWED_CLIENTS=playos-device
PLAYOS_TICKET_ISSUER=$ORIGIN
PLAYOS_TICKET_KEYS='{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}'
PLAYOS_TICKET_ACTIVE_KID=k1
PLAYOS_WEB_SESSION_KEY=$web_session_key
PLAYOS_WEB_ALLOWED_NEXT_ORIGINS=https://store.lvh.me:$HTTPS_PORT
PLAYOS_WEB_CORS_ORIGINS=https://store.lvh.me:$HTTPS_PORT
PLAYOS_MARKETPLACE_DB_PASSWORD=local-public-marketplace-password
PLAYOS_MARKETPLACE_STORE_KEY_PATH=$TMP/store-key.sec
PLAYOS_MARKETPLACE_PUBLIC_BASE_URL=https://store.lvh.me:$HTTPS_PORT
MARKETPLACE_DOMAIN=store.lvh.me
PLAYOS_TENANT=playos
REALM_NAME=playos
REALM_DISPLAY_NAME=PlayOSUniverse
PLAYOS_FOUNDATION_SITE_DIR=$REPO_DIR/../playos-foundation/site
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
EOF

mkdir -p "$TMP/marketplace-data"
chmod 0777 "$TMP/marketplace-data"
umask 077
openssl rand -hex 32 > "$TMP/store-key.sec"
chmod 0644 "$TMP/store-key.sec"
export PLAYOS_ENV_FILE="$TMP/env"
export PLAYOS_IDENTITY_COMPOSE_FILE="$TMP/compose.yml"
load_env
load_defaults

echo "== starting disposable public stack (project playos-public-test) =="
"$SCRIPT_DIR/apply-realm.sh" >"$TMP/apply.log" 2>&1 || {
    echo "error: apply-realm failed; see below" >&2
    tail -60 "$TMP/apply.log" >&2
    exit 1
}
CONFIRM_HARDENING=1 "$SCRIPT_DIR/apply-hardening.sh" >"$TMP/harden.log" 2>&1 || {
    echo "error: apply-hardening failed; see below" >&2
    tail -60 "$TMP/harden.log" >&2
    exit 1
}
echo "ok   apply-hardening"
compose up -d --build --wait accountd web caddy >"$TMP/up.log" 2>&1 || {
    echo "error: compose up failed; see below" >&2
    tail -60 "$TMP/up.log" >&2
    exit 1
}

# Obtain the Caddy internal root CA for TLS verification.
for _ in $(seq 1 30); do
    if compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt \
        > "$TMP/caddy-root.crt" 2>/dev/null && [ -s "$TMP/caddy-root.crt" ]; then
        break
    fi
    sleep 1
done
if [ ! -s "$TMP/caddy-root.crt" ]; then
    echo "error: could not obtain Caddy internal root certificate" >&2
    exit 1
fi

echo "== public route/issuer checks =="
disc="$(curl -fsS --cacert "$TMP/caddy-root.crt" --max-time 15 \
    "$ORIGIN/realms/playos/.well-known/openid-configuration")"
issuer="$(jq -r .issuer <<<"$disc")"
[ "$issuer" = "$ORIGIN/realms/playos" ] || { echo "FAIL issuer=$issuer" >&2; exit 1; }
echo "ok   issuer=$issuer"
for path in /admin/ /admin/realms/playos /realms/master/.well-known/openid-configuration; do
    code="$(curl -sS --cacert "$TMP/caddy-root.crt" --max-time 10 -o /dev/null -w '%{http_code}' "$ORIGIN$path")"
    if [ "$code" != "404" ] && [ "$code" != "403" ]; then
        echo "FAIL $path returned HTTP $code (expected 403/404)" >&2
        exit 1
    fi
    echo "ok   $path denied externally (HTTP $code)"
done

echo "== user-preserving public-origin update + drift =="
CONFIRM_PUBLIC_UPDATE=1 "$SCRIPT_DIR/update-public-origin.sh" >"$TMP/update.log" 2>&1 || {
    tail -40 "$TMP/update.log" >&2; exit 1; }
echo "ok   update-public-origin completed"
"$SCRIPT_DIR/check-drift.sh" >"$TMP/drift.log" 2>&1 || {
    tail -60 "$TMP/drift.log" >&2; exit 1; }
echo "ok   check-drift"

echo "== contract tests over public HTTPS (admin seam to loopback) =="
SSL_CERT_FILE="$TMP/caddy-root.crt" \
KEYCLOAK_BASE="$ORIGIN" \
KEYCLOAK_ADMIN_BASE="http://127.0.0.1:${KC_PORT}" \
KEYCLOAK_ADMIN_HOST="$ADMIN_HOST" \
SKIP_BROKER_TEST=1 \
    "$SCRIPT_DIR/run-tests.sh" >"$TMP/tests.log" 2>&1 || {
        tail -80 "$TMP/tests.log" >&2; exit 1; }
tail -3 "$TMP/tests.log"
echo "ok   contract tests"

echo "== public smoke =="
SMOKE_CACERT="$TMP/caddy-root.crt" CHECK_HTTP=0 \
    "$SCRIPT_DIR/public-smoke.sh" "$ORIGIN" >"$TMP/smoke.log" 2>&1 || {
        cat "$TMP/smoke.log" >&2; exit 1; }
grep -E '^ok |public smoke OK' "$TMP/smoke.log"

echo "== marketplace smoke =="
SMOKE_CACERT="$TMP/caddy-root.crt" \
    "$SCRIPT_DIR/marketplace-smoke.sh" "https://store.lvh.me:${HTTPS_PORT}" >"$TMP/marketplace-smoke.log" 2>&1 || {
        cat "$TMP/marketplace-smoke.log" >&2; exit 1; }
grep -E '^ok |marketplace smoke OK' "$TMP/marketplace-smoke.log"

echo "== BFF login/session + activate/register page checks =="
SSL_CERT_FILE="$TMP/caddy-root.crt" ORIGIN="$ORIGIN" HTTPS_PORT="$HTTPS_PORT" \
    python3 - "$TMP" <<'PY'
import html
import http.cookiejar
import json
import os
import re
import sys
import urllib.parse
import urllib.request

origin = os.environ["ORIGIN"]
store_origin = "https://store.lvh.me:" + os.environ["HTTPS_PORT"]
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler())

def open_url(url, data=None):
    req = urllib.request.Request(url, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as r:
            return r.geturl(), r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        print(f"HTTP {e.code} for {req.full_url}: {body[:1200]}", file=sys.stderr)
        raise

# Sign in through the BFF using the contract-test player user.
url, status, page = open_url(origin + "/auth/login?next=/")
for _ in range(8):
    if 'id="kc-form-login"' in page or "kc-form-login" in page:
        action = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
        if not action:
            action = re.search(r'<form[^>]*action="([^"]+)"', page)
        assert action, "login form action not found"
        fields = {}
        for tag in re.findall(r"<input[^>]*>", page):
            name = re.search(r'name="([^"]+)"', tag)
            if not name:
                continue
            val = re.search(r'value="([^"]*)"', tag)
            fields[html.unescape(name.group(1))] = html.unescape(val.group(1)) if val else ""
        fields.update({"username": "s27-player", "password": "S27-Player-Pass-1!",
                       "credentialId": fields.get("credentialId", "")})
        body = urllib.parse.urlencode(fields).encode()
        url, status, page = open_url(urllib.parse.urljoin(url, html.unescape(action.group(1))), body)
        break
    break

session_url, status, body = open_url(origin + "/auth/session")
data = json.loads(body)
assert data.get("enabled") is True, data
assert data.get("authenticated") is True, data
print("ok   BFF login + /auth/session authenticated:", data.get("username"))

# S133: the store portal is served on the marketplace host and reads the session
# cross-origin with exact-origin credentialed CORS.
req = urllib.request.Request(store_origin + "/")
with urllib.request.urlopen(req, timeout=25) as r:
    portal = r.read().decode(errors="replace")
    assert r.status == 200 and "PlayOS Store" in portal and "assets/portal.js" in portal, portal[:300]
print("ok   Store portal / serves the PlayOS Store front page")

req = urllib.request.Request(origin + "/auth/session")
req.add_header("Origin", store_origin)
with opener.open(req, timeout=15) as r:
    assert r.headers.get("Access-Control-Allow-Origin") == store_origin, r.headers
    assert r.headers.get("Access-Control-Allow-Credentials") == "true", r.headers
    sess = json.loads(r.read().decode())
    assert sess.get("authenticated") is True, sess
print("ok   /auth/session allows the store origin with credentials (authenticated)")

req = urllib.request.Request(origin + "/auth/session")
req.add_header("Origin", "https://evil.invalid")
with opener.open(req, timeout=15) as r:
    assert r.headers.get("Access-Control-Allow-Origin") is None, r.headers
print("ok   /auth/session rejects an unlisted CORS origin")

# With a session, /activate?user_code=... redirects to Keycloak's device page.
try:
    opener.open(origin + "/activate?user_code=ABCD-EFGH", timeout=15)
    raise AssertionError("expected device verification redirect")
except urllib.error.HTTPError as e:
    raise
except Exception:
    pass
# Check redirect manually with a non-following opener sharing cookies.
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
nr = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect())
try:
    nr.open(origin + "/activate?user_code=ABCD-EFGH", timeout=15)
    raise AssertionError("expected 302 from /activate")
except urllib.error.HTTPError as e:
    loc = e.headers.get("Location", "")
    assert e.code in (301, 302, 303, 307, 308), e.code
    assert "/realms/playos/device" in loc and "ABCD-EFGH" in loc, loc
    print("ok   /activate redirects signed-in user to Keycloak device verification")

# Registration entry point starts Keycloak's create-account flow.
nr2 = urllib.request.build_opener(NoRedirect())
try:
    nr2.open(origin + "/auth/register?next=/", timeout=15)
    raise AssertionError("expected redirect from /auth/register")
except urllib.error.HTTPError as e:
    assert e.code in (301, 302, 303, 307, 308), e.code
    loc = e.headers.get("Location", "")
    assert "/realms/playos/protocol/openid-connect/auth" in loc, loc
    assert "prompt=create" in loc or "kc_action=register" in loc or "login" in loc, loc
    print("ok   /auth/register redirects to Keycloak registration")
PY

echo
echo "PASS: local public-stack rehearsal completed"
