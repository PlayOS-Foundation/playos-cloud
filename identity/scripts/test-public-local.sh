#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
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
    rm -rf "$TMP" 2>/dev/null || true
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
PLAYOS_SAVES_DB_PASSWORD=local-public-saves-password
PLAYOS_REGISTER_RATE_LIMIT=20
PLAYOS_TENANTS="playos=$ORIGIN/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs"
PLAYOS_ALLOWED_CLIENTS=playos-device,playos-web,playos-cli
PLAYOS_TICKET_ISSUER=$ORIGIN
PLAYOS_TICKET_KEYS='{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}'
PLAYOS_TICKET_ACTIVE_KID=k1
PLAYOS_WEB_SESSION_KEY=$web_session_key
PLAYOS_WEB_ALLOWED_NEXT_ORIGINS=https://store.lvh.me:$HTTPS_PORT
PLAYOS_WEB_CORS_ORIGINS=https://store.lvh.me:$HTTPS_PORT
PLAYOS_MARKETPLACE_DB_PASSWORD=local-public-marketplace-password
PLAYOS_MARKETPLACE_ISSUER=$ORIGIN/realms/playos
PLAYOS_MARKETPLACE_CLIENTS=playos-web,playos-publisher,playos-cli
PLAYOS_MARKETPLACE_STORE_KEY_PATH=$TMP/store-key.sec
PLAYOS_MARKETPLACE_PUBLIC_BASE_URL=https://store.lvh.me:$HTTPS_PORT
PLAYOS_MARKETPLACE_PORTAL_EXTRA_CONNECT_SRC=$ORIGIN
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

# Sprint 127: cloud saves full-stack round-trip (ticket -> savesd via Caddy).
def save_req(method, path, payload=None, token=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(origin + path, data=data, method=method)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw.decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}

token_req = urllib.request.Request(
    origin + "/realms/playos/protocol/openid-connect/token",
    data=urllib.parse.urlencode({
        "grant_type": "password", "client_id": "playos-device",
        "username": "s27-player", "password": "S27-Player-Pass-1!",
        "scope": "openid"}).encode(),
    headers={"Content-Type": "application/x-www-form-urlencoded"})
with urllib.request.urlopen(token_req, timeout=25) as r:
    access_token = json.loads(r.read().decode())["access_token"]
status, ticket_doc = save_req("POST", "/api/v1/tickets",
    {"service": "saves", "title": "com.example.cloud-demo"}, access_token)
assert status == 200 and ticket_doc.get("ticket"), (status, ticket_doc)
ticket = ticket_doc["ticket"]
slot_path = "/api/v1/saves/com.example.cloud-demo/autosave"
def put_save(base, body):
    raw = body.encode()
    import base64 as _b64, hashlib as _hashlib
    return save_req("PUT", slot_path, {
        "base_version": base,
        "sha256": _hashlib.sha256(raw).hexdigest(),
        "payload_base64": _b64.b64encode(raw).decode()}, ticket)

status, saved = put_save(0, "local rehearsal v1")
assert status == 200 and saved.get("version") == 1, (status, saved)
status, listed = save_req("GET", "/api/v1/saves/com.example.cloud-demo", token=ticket)
assert status == 200 and listed.get("count") == 1 and listed["slots"][0]["slot"] == "autosave", (status, listed)
status, down = save_req("GET", slot_path, token=ticket)
assert status == 200 and down.get("version") == 1 and down.get("payload_base64"), (status, down)
status, conflict = put_save(0, "stale write")
assert status == 409 and conflict.get("error") == "conflict" and conflict.get("current", {}).get("version") == 1, (status, conflict)
status, saved2 = put_save(1, "local rehearsal v2")
assert status == 200 and saved2.get("version") == 2, (status, saved2)

# Second account isolation: s27-default is seeded by the contract tests.
t2_req = urllib.request.Request(
    origin + "/realms/playos/protocol/openid-connect/token",
    data=urllib.parse.urlencode({
        "grant_type": "password", "client_id": "playos-device",
        "username": "s27-default", "password": "S27-Default-Pass-1!",
        "scope": "openid"}).encode(),
    headers={"Content-Type": "application/x-www-form-urlencoded"})
with urllib.request.urlopen(t2_req, timeout=25) as r:
    token2 = json.loads(r.read().decode())["access_token"]
status, ticket_doc2 = save_req("POST", "/api/v1/tickets",
    {"service": "saves", "title": "com.example.cloud-demo"}, token2)
assert status == 200 and ticket_doc2.get("ticket"), (status, ticket_doc2)
ticket2 = ticket_doc2["ticket"]
status, listed2 = save_req("GET", "/api/v1/saves/com.example.cloud-demo", token=ticket2)
assert status == 200 and listed2.get("count") == 0, (status, listed2)
status, _ = save_req("GET", slot_path, token=ticket2)
assert status == 404, status
print("ok   cloud saves account isolation (s27-player vs s27-default)")

del_req = urllib.request.Request(origin + slot_path + "?base_version=2", method="DELETE")
del_req.add_header("Authorization", "Bearer " + ticket)
try:
    with urllib.request.urlopen(del_req, timeout=25) as r:
        del_status = r.status
except urllib.error.HTTPError as e:
    del_status = e.code
assert del_status == 204, del_status
status, _ = save_req("GET", slot_path, token=ticket)
assert status == 404, status
print("ok   cloud saves ticket -> savesd round-trip (upload/list/download/conflict/delete)")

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

# S126: publisher onboarding page + accountd-backed BFF proxy.
def request_json(method, url, payload=None, op=opener, headers=None):
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with op.open(req, timeout=25) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}

req = urllib.request.Request(origin + "/publisher")
with urllib.request.urlopen(req, timeout=25) as r:
    pubpage = r.read().decode(errors="replace")
    assert r.status == 200 and "publisher-root" in pubpage and "assets/publisher.js" in pubpage, pubpage[:300]
print("ok   /publisher serves the publisher onboarding page")

status, me = request_json("GET", origin + "/publisher/api/me")
assert status == 200 and me.get("ok") is True, (status, me)
assert me.get("role") == "none" and me.get("application") is None, me
print("ok   /publisher/api/me: signed-in player has no application yet")

apply_payload = {
    "publisher_name": "Local Rehearsal Studio",
    "website": "https://example.com/rehearsal",
    "reason": "Publishing a test game through the disposable local rehearsal.",
}
status, applied = request_json("POST", origin + "/publisher/api/apply",
                               apply_payload, headers={"Origin": origin})
assert status == 201 and applied.get("ok") is True, (status, applied)
app_id = applied["application"]["id"]
assert applied["application"].get("status") == "pending", applied
print("ok   publisher application submitted (pending, id=%s)" % app_id)

def err_code(doc):
    err = doc.get("error")
    if isinstance(err, dict):
        return err.get("code", "")
    return err or ""

status, dup = request_json("POST", origin + "/publisher/api/apply",
                           apply_payload, headers={"Origin": origin})
assert status == 409 and err_code(dup) == "application_pending", (status, dup)
print("ok   duplicate publisher application rejected (409 application_pending)")

status, evil = request_json("POST", origin + "/publisher/api/apply",
                            apply_payload, headers={"Origin": "https://evil.invalid"})
assert status == 403, (status, evil)
print("ok   cross-origin publisher POST rejected (403)")

status, forb = request_json("GET", origin + "/publisher/api/admin/applications")
assert status == 403, (status, forb)
print("ok   player cannot list publisher applications (403)")

plain = urllib.request.build_opener()
try:
    plain.open(urllib.request.Request(origin + "/publisher/api/me"), timeout=15)
    raise AssertionError("expected 401 from /publisher/api/me")
except urllib.error.HTTPError as e:
    assert e.code == 401 and "auth_required" in e.read().decode(errors="replace"), e.code
print("ok   unauthenticated /publisher/api/me -> 401 auth_required")

# Admin signs in through the BFF and approves the pending application.
admin_jar = http.cookiejar.CookieJar()
admin_opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(admin_jar), urllib.request.HTTPSHandler())
login_url = origin + "/auth/login?next=" + urllib.parse.quote("/publisher")
with admin_opener.open(urllib.request.Request(login_url), timeout=25) as r:
    page = r.read().decode(errors="replace")
    url = r.geturl()
for _ in range(8):
    if "kc-form-login" not in page:
        break
    action = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    if not action:
        action = re.search(r'<form[^>]*action="([^"]+)"', page)
    assert action, "admin login form action not found"
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page):
        name = re.search(r'name="([^"]+)"', tag)
        if not name:
            continue
        val = re.search(r'value="([^"]*)"', tag)
        fields[html.unescape(name.group(1))] = html.unescape(val.group(1)) if val else ""
    fields.update({"username": "s27-admin", "password": "S27-Admin-Pass-1!",
                   "credentialId": fields.get("credentialId", "")})
    body = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(urllib.parse.urljoin(url, html.unescape(action.group(1))),
                                 data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    with admin_opener.open(req, timeout=25) as r:
        page = r.read().decode(errors="replace")
        url = r.geturl()

status, admin_me = request_json("GET", origin + "/publisher/api/me", op=admin_opener)
assert status == 200 and "admin" in (admin_me.get("roles") or []), (status, admin_me)
print("ok   admin BFF session carries the admin role")

status, listing = request_json("GET", origin + "/publisher/api/admin/applications?status=pending",
                               op=admin_opener)
assert status == 200 and any(a.get("id") == app_id for a in listing.get("applications", [])), (status, listing)
print("ok   admin sees the pending publisher application")

status, approved = request_json(
    "POST", origin + "/publisher/api/admin/applications/%s/approve" % app_id,
    {}, op=admin_opener, headers={"Origin": origin})
assert status == 200 and approved.get("application", {}).get("status") == "approved", (status, approved)
print("ok   admin approved the application (publisher realm role granted)")

# Sprint 147: marketplace proxy role/CSRF guards on the BFF before S147 console E2E.
status, no_role = request_json("GET", origin + "/publisher/api/marketplace/packages")
assert status == 403 and err_code(no_role) == "forbidden_publisher", (status, no_role)
print("ok   player session without the publisher role cannot use the marketplace proxy (403)")

status, admin_pkgs = request_json("GET", origin + "/publisher/api/marketplace/packages", op=admin_opener)
assert status == 200 and isinstance(admin_pkgs.get("packages"), list), (status, admin_pkgs)
print("ok   admin BFF session lists marketplace packages through the proxy")

status, admin_audit = request_json("GET", origin + "/publisher/api/marketplace/admin/audit?limit=5", op=admin_opener)
assert status == 200 and isinstance(admin_audit.get("events"), list), (status, admin_audit)
print("ok   admin BFF session reads the marketplace audit log through the proxy")

status, csrf_mkt = request_json(
    "POST", origin + "/publisher/api/marketplace/packages/com.example.rehearsal/1.0.0/publish",
    {}, op=admin_opener, headers={"Origin": "https://evil.invalid"})
assert status == 403, (status, csrf_mkt)
print("ok   cross-origin marketplace proxy write rejected (403)")

plain_unauth = urllib.request.build_opener()
try:
    plain_unauth.open(urllib.request.Request(origin + "/publisher/api/marketplace/packages"), timeout=15)
    raise AssertionError("expected 401 from the marketplace proxy")
except urllib.error.HTTPError as e:
    assert e.code == 401 and "auth_required" in e.read().decode(errors="replace"), e.code
print("ok   unauthenticated marketplace proxy -> 401 auth_required")
PY

echo "== publisher CLI auth, release channels and metadata E2E (Sprint 126) =="
SSL_CERT_FILE="$TMP/caddy-root.crt" \
    python3 - "$TMP" "$ORIGIN" "$HTTPS_PORT" "$REPO_DIR" <<'PYCLI'
import html
import http.cookiejar
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

tmp, origin, https_port, repo_dir = sys.argv[1:5]
store_origin = "https://store.lvh.me:" + https_port
workspace = os.path.dirname(repo_dir)
tools_dir = os.path.join(workspace, "playos-tools")
playos = os.path.join(tools_dir, "sdk", "bin", "playos")
signing_key = os.path.join(workspace, "playos-refdistro", "keys", "dev", "manifest-key.sec")
cacert = os.path.join(tmp, "caddy-root.crt")

env = os.environ.copy()
env.update({
    "XDG_CONFIG_HOME": os.path.join(tmp, "xdg"),
    "HOME": os.path.join(tmp, "home"),
    "SSL_CERT_FILE": cacert,
    "PYTHONDONTWRITEBYTECODE": "1",
})
os.makedirs(env["HOME"], exist_ok=True)
for key in ("PLAYOS_SDK", "PLAYOS_TEMPLATES_DIR", "PLAYOS_REFDISTRO",
            "PLAYOS_DEV_KEY", "SOURCE_DATE_EPOCH", "PLAYOS_MARKETPLACE_TOKEN"):
    env.pop(key, None)

def run_cli(*args, timeout=120):
    return subprocess.run([sys.executable, playos, *args], capture_output=True,
                          text=True, env=env, timeout=timeout)

# Minimal signed package fixture for the rehearsal.
game_dir = os.path.join(tmp, "rehearsal-game")
os.makedirs(os.path.join(game_dir, "bin"), exist_ok=True)
manifest = {
    "id": "com.example.rehearsal",
    "name": "Rehearsal Game",
    "version": "1.0.0",
    "executable": "bin/game",
    "api_version": 1,
    "graphics": "opengl",
    "architecture": "x86_64",
    "controllers": True,
    "network": False,
    "description": "Disposable local rehearsal fixture for Sprint 126/136.",
    "leaderboards": [
        {
            "id": "high",
            "name": "High score",
            "description": "Best run score",
            "score_type": "integer",
            "order": "higher",
            "min": 0,
            "max": 1000000,
            "unit": "pts",
            "visibility": "public",
        },
    ],
    "achievements": [
        {
            "id": "first-run",
            "name": "First run",
            "description": "Finish a run",
            "points": 10,
            "target": 1,
        },
    ],
}
with open(os.path.join(game_dir, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
with open(os.path.join(game_dir, "bin", "game"), "w", encoding="utf-8") as f:
    f.write("#!/bin/sh\nexit 0\n")
os.chmod(os.path.join(game_dir, "bin", "game"), 0o755)

gpk = os.path.join(tmp, "rehearsal-game-1.0.0.gpk")
r = run_cli("pkg", "package", game_dir, gpk, "--key", signing_key, "--json")
assert r.returncode == 0, r.stdout + r.stderr
print("ok   built signed rehearsal package with the dev key")

# Start `playos auth login` (device grant) and drive the browser flow via HTTP.
proc = subprocess.Popen(
    [sys.executable, playos, "auth", "login", "--issuer", origin,
     "--store", store_origin, "--no-browser", "--json"],
    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True, env=env)
stderr_lines = []
verify = None
for _ in range(10):
    line = proc.stderr.readline()
    if not line:
        break
    stderr_lines.append(line)
    m = re.search(r"Open (\S+)", line)
    if m:
        verify = m.group(1)
        break
    if proc.poll() is not None:
        break
assert verify, "auth login did not print a verification URL: %r" % (stderr_lines,)

def _form_fields(page):
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page, flags=re.S):
        name = re.search(r'name="([^"]+)"', tag)
        if not name:
            continue
        value = re.search(r'value="([^"]*)"', tag)
        fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ""
    return fields

def _form_action(page, form_id=None, marker=None):
    for match in re.finditer(r"<form[^>]*>", page, flags=re.S):
        tag = match.group(0)
        if form_id and f'id="{form_id}"' not in tag:
            continue
        if marker and marker not in page[match.start():]:
            continue
        action = re.search(r'action="([^"]+)"', tag)
        if action:
            return html.unescape(action.group(1))
    return None

jar = http.cookiejar.CookieJar()
browser = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler())

def open_page(url_or_req, data=None):
    req = url_or_req
    if isinstance(url_or_req, str):
        req = urllib.request.Request(url_or_req, data=data)
        if data is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with browser.open(req, timeout=25) as resp:
            return resp.status, resp.geturl(), resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.geturl(), exc.read().decode(errors="replace")

status, url, page = open_page(verify)
for _ in range(10):
    if "kc-form-login" in page:
        action = _form_action(page, form_id="kc-form-login")
        assert action, "login form action not found"
        fields = _form_fields(page)
        fields.update({"username": "s27-player", "password": "S27-Player-Pass-1!",
                       "credentialId": fields.get("credentialId", "")})
        body = urllib.parse.urlencode(fields).encode()
        status, url, page = open_page(urllib.parse.urljoin(url, action), body)
        continue
    if "<form" in page and 'name="accept"' in page:
        break
    break
action = _form_action(page, marker='name="accept"')
assert action, "device consent form not reached: %s" % page[:400]
fields = _form_fields(page)
fields["accept"] = "Yes"
body = urllib.parse.urlencode(fields).encode()
status, url, page = open_page(urllib.parse.urljoin(url, action), body)
assert "Device" in page or status in (200, 302), (status, page[:200])
print("ok   device grant verification confirmed in browser flow")

try:
    out, err = proc.communicate(timeout=90)
except subprocess.TimeoutExpired:
    proc.kill()
    out, err = proc.communicate()
assert proc.returncode == 0, "auth login failed (%s): %s %s" % (proc.returncode, out, err + "".join(stderr_lines))
login_doc = json.loads(out)
assert login_doc.get("ok") is True and login_doc.get("signed_in") is True, login_doc
assert login_doc.get("username") == "s27-player" and login_doc.get("client_id") == "playos-cli", login_doc
assert login_doc.get("cache_mode_ok") is True, login_doc
combined = out + err + "".join(stderr_lines)
assert "eyJ" not in combined, "auth login printed a token"
cache_file = os.path.join(env["XDG_CONFIG_HOME"], "playos", "auth.json")
assert stat.S_IMODE(os.stat(cache_file).st_mode) == 0o600, oct(os.stat(cache_file).st_mode)
assert stat.S_IMODE(os.stat(os.path.dirname(cache_file)).st_mode) == 0o700
cache = json.load(open(cache_file))
assert cache.get("client_id") == "playos-cli" and cache.get("username") == "s27-player", list(cache.keys())
print("ok   playos auth login cached the playos-cli token (0600 file in 0700 dir)")

r = run_cli("auth", "status", "--json")
assert r.returncode == 0, r.stdout + r.stderr
status_doc = json.loads(r.stdout)
assert status_doc.get("signed_in") is True and status_doc.get("cache_mode_ok") is True, status_doc
assert "eyJ" not in r.stdout + r.stderr, "auth status printed a token"
print("ok   playos auth status reports signed in without printing tokens")

notes_file = os.path.join(tmp, "release-notes.txt")
with open(notes_file, "w", encoding="utf-8") as f:
    f.write("Local rehearsal release notes.\nSecond line of notes.\n")

r = run_cli("publish", "--store", store_origin, "--channel", "beta",
            "--release-notes-file", notes_file, "--category", "arcade",
            "--json", gpk)
assert r.returncode == 0, r.stdout + r.stderr
published = json.loads(r.stdout)
assert published.get("ok") is True and published.get("app_id") == "com.example.rehearsal", published
assert "beta" in published.get("channels", []) and "prod" not in published.get("channels", []), published
assert published.get("release_notes") == "Local rehearsal release notes.\nSecond line of notes.", published.get("release_notes")
assert published.get("categories") == ["arcade"], published.get("categories")
beta_url = (published.get("channel_catalog_urls") or {}).get("beta", "")
assert beta_url.endswith("?channel=beta"), published.get("channel_catalog_urls")
print("ok   playos publish --channel beta uploaded metadata with the cached playos-cli token")

def fetch_json(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with browser.open(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}

status, official = fetch_json(store_origin + "/api/v1/marketplace/catalog.json")
assert status == 200 and official.get("catalog_version") == 1 and official.get("signature"), official
assert all(i.get("app_id") != "com.example.rehearsal" for i in official.get("items", [])), official
status, beta = fetch_json(store_origin + "/api/v1/marketplace/catalog.json?channel=beta")
assert status == 200 and beta.get("catalog_version") == 1 and beta.get("signature"), beta
assert any(i.get("app_id") == "com.example.rehearsal" for i in beta.get("items", [])), beta
status, bad = fetch_json(store_origin + "/api/v1/marketplace/catalog.json?channel=bogus")
assert status == 400 and bad.get("error", {}).get("code") == "invalid_channel", (status, bad)
print("ok   beta catalog signed and contains the package; official catalog stays prod-only")

r = run_cli("publish", "--store", store_origin, "--channel", "prod",
            "--category", "arcade", "--json", gpk)
assert r.returncode == 0, r.stdout + r.stderr
prod_doc = json.loads(r.stdout)
assert "prod" in prod_doc.get("channels", []) and prod_doc.get("ok") is True, prod_doc
status, official = fetch_json(store_origin + "/api/v1/marketplace/catalog.json")
assert any(i.get("app_id") == "com.example.rehearsal" for i in official.get("items", [])), official
status, app_detail = fetch_json(store_origin + "/api/v1/marketplace/apps/com.example.rehearsal")
assert status == 200, (status, app_detail)
print("ok   promoting to prod adds the package to the official catalog")

# Demote beta with the cached token to prove channel unpublish + audit.
token = cache["access_token"]
req = urllib.request.Request(
    store_origin + "/api/v1/marketplace/packages/com.example.rehearsal/1.0.0/channels/beta/unpublish",
    data=b"", method="POST",
    headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
with browser.open(req, timeout=25) as resp:
    unpub = json.loads(resp.read().decode())
assert unpub.get("ok") is True, unpub
status, beta = fetch_json(store_origin + "/api/v1/marketplace/catalog.json?channel=beta")
assert all(i.get("app_id") != "com.example.rehearsal" for i in beta.get("items", [])), beta
status, official = fetch_json(store_origin + "/api/v1/marketplace/catalog.json")
assert any(i.get("app_id") == "com.example.rehearsal" for i in official.get("items", [])), official
print("ok   channel unpublish removes beta from its catalog while prod remains")

r = run_cli("auth", "logout", "--json")
assert r.returncode == 0, r.stdout + r.stderr
assert not os.path.exists(cache_file), "auth logout left the cache file behind"
r = run_cli("auth", "status", "--json")
assert r.returncode == 1 and json.loads(r.stdout).get("error", {}).get("code") == "auth_required", r.stdout + r.stderr
r = run_cli("publish", "--store", store_origin, "--channel", "prod", "--json", gpk)
assert r.returncode == 1, r.stdout + r.stderr
assert json.loads(r.stdout).get("error", {}).get("code") == "auth_required", r.stdout + r.stderr
print("ok   playos auth logout revoked/deleted the cache; publish without auth -> auth_required")
PYCLI

echo "== audit trail rows (Postgres) =="
mk_audit="$(compose exec -T postgres psql -U keycloak -d playos_marketplace -tAc \
    "select count(*) from marketplace_audit where app_id='com.example.rehearsal' and kind='channel_publish'" | tr -d '[:space:]')"
[ "${mk_audit:-0}" -ge 2 ] || { echo "FAIL marketplace_audit channel_publish rows=$mk_audit" >&2; exit 1; }
echo "ok   marketplace_audit has ${mk_audit} channel_publish row(s)"
mk_unpub="$(compose exec -T postgres psql -U keycloak -d playos_marketplace -tAc \
    "select count(*) from marketplace_audit where app_id='com.example.rehearsal' and kind='channel_unpublish'" | tr -d '[:space:]')"
[ "${mk_unpub:-0}" -ge 1 ] || { echo "FAIL marketplace_audit channel_unpublish rows=$mk_unpub" >&2; exit 1; }
echo "ok   marketplace_audit has ${mk_unpub} channel_unpublish row(s)"
pub_events="$(compose exec -T postgres psql -U keycloak -d playos_account -tAc \
    "select string_agg(action, ',' order by id) from publisher_application_events" | tr -d '[:space:]')"
case "$pub_events" in
    submitted,approved*) echo "ok   publisher_application_events: $pub_events" ;;
    *) echo "FAIL publisher_application_events=$pub_events (expected submitted,approved)" >&2; exit 1 ;;
esac

echo "== publisher console marketplace proxy (Sprint 147) =="
SSL_CERT_FILE="$TMP/caddy-root.crt" \
    python3 - "$TMP" "$ORIGIN" <<'PYMKT'
import html
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

tmp, origin = sys.argv[1:3]

def bff_login(username, password, next_path="/publisher"):
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler())
    login_url = origin + "/auth/login?next=" + urllib.parse.quote(next_path)
    with op.open(urllib.request.Request(login_url), timeout=25) as r:
        page = r.read().decode(errors="replace")
        url = r.geturl()
    for _ in range(8):
        if "kc-form-login" not in page:
            break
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
        fields.update({"username": username, "password": password,
                       "credentialId": fields.get("credentialId", "")})
        body = urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(urllib.parse.urljoin(url, html.unescape(action.group(1))),
                                     data=body,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with op.open(req, timeout=25) as r:
            page = r.read().decode(errors="replace")
            url = r.geturl()
    return op

def req(op, method, path, payload=None, headers=None, raw=None, content_type=None):
    hdrs = dict(headers or {})
    data = raw
    if payload is not None:
        data = json.dumps(payload).encode()
        hdrs["Content-Type"] = "application/json"
    if content_type:
        hdrs["Content-Type"] = content_type
    request = urllib.request.Request(origin + path, data=data, method=method, headers=hdrs)
    try:
        with op.open(request, timeout=60) as r:
            text = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(text or "{}")
            except ValueError:
                return r.status, {"raw": text}
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(text or "{}")
        except ValueError:
            return e.code, {"raw": text}

def err_code(doc):
    err = doc.get("error")
    if isinstance(err, dict):
        return err.get("code", "")
    return err or ""

player = bff_login("s27-player", "S27-Player-Pass-1!")
admin = bff_login("s27-admin", "S27-Admin-Pass-1!")

status, me = req(player, "GET", "/publisher/api/me")
assert status == 200 and me.get("role") == "publisher", (status, me)
print("ok   freshly approved publisher BFF session carries the publisher role")

status, listing = req(player, "GET", "/publisher/api/marketplace/packages?status=published")
assert status == 200 and isinstance(listing.get("packages"), list), (status, listing)
match = [p for p in listing["packages"]
         if p.get("app_id") == "com.example.rehearsal" and p.get("version") == "1.0.0"]
assert match and "prod" in (match[0].get("channels") or []), listing
print("ok   proxy lists the published rehearsal package with channel badges")

status, channels = req(player, "GET",
    "/publisher/api/marketplace/packages/com.example.rehearsal/1.0.0/channels")
assert status == 200 and "prod" in (channels.get("channels") or []), (status, channels)
print("ok   proxy reads package channels")

status, devpub = req(player, "POST",
    "/publisher/api/marketplace/packages/com.example.rehearsal/1.0.0/channels/dev/publish",
    {}, headers={"Origin": origin})
assert status == 200, (status, devpub)
status, devunpub = req(player, "POST",
    "/publisher/api/marketplace/packages/com.example.rehearsal/1.0.0/channels/dev/unpublish",
    {}, headers={"Origin": origin})
assert status == 200, (status, devunpub)
print("ok   proxy toggles a release channel (dev publish/unpublish)")

app_meta = {
    "long_description": "Rehearsal app metadata through the publisher console proxy.",
    "homepage": "https://example.com/rehearsal",
    "license": "MIT",
}
status, updated = req(player, "PUT", "/publisher/api/marketplace/apps/com.example.rehearsal/meta",
                      app_meta, headers={"Origin": origin})
assert status == 200 and updated.get("metadata", {}).get("license") == "MIT", (status, updated)
status, app_view = req(player, "GET", "/publisher/api/marketplace/apps/com.example.rehearsal")
assert status == 200 and app_view.get("metadata", {}).get("license") == "MIT", (status, app_view)
print("ok   proxy updates and reads S145 app-level metadata")

gpk = os.path.join(tmp, "rehearsal-game-1.0.0.gpk")
with open(gpk, "rb") as f:
    gpk_bytes = f.read()
boundary = "----playosrehearsalboundary"
body = (
    ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rehearsal-game-1.0.0.gpk\"\r\n"
     "Content-Type: application/octet-stream\r\n\r\n" % boundary).encode()
    + gpk_bytes
    + ("\r\n--%s--\r\n" % boundary).encode()
)
status, uploaded = req(player, "POST", "/publisher/api/marketplace/packages",
                       raw=body, headers={"Origin": origin},
                       content_type="multipart/form-data; boundary=" + boundary)
assert status in (200, 201) and uploaded.get("ok") is True, (status, uploaded)
assert uploaded.get("app_id") == "com.example.rehearsal", uploaded
assert uploaded.get("duplicate") is True or uploaded.get("status") == "draft", uploaded
print("ok   proxy streams a multipart .gpk upload (%s)" % ("duplicate" if uploaded.get("duplicate") else "stored"))

status, audit = req(admin, "GET",
    "/publisher/api/marketplace/admin/audit?kind=app_metadata_update&limit=5")
assert status == 200 and any(e.get("kind") == "app_metadata_update" for e in audit.get("events") or []), (status, audit)
print("ok   proxy audit filter (kind=app_metadata_update) returns the app metadata event")

status, forb_audit = req(player, "GET", "/publisher/api/marketplace/admin/audit")
assert status == 403 and err_code(forb_audit) == "forbidden_publisher", (status, forb_audit)
print("ok   publisher cannot read the admin audit log through the proxy (403)")

status, bad_meta = req(player, "PUT", "/publisher/api/marketplace/apps/com.example.rehearsal/meta",
                       {"screenshots": ["http://insecure.example/x.png"]}, headers={"Origin": origin})
assert status == 400 and err_code(bad_meta) == "invalid_metadata", (status, bad_meta)
print("ok   proxy passes through marketplace validation errors (invalid_metadata)")

# Sprint 149: featured list + download stats + service worker through the real stack.
import time

store_origin = origin.replace("://auth.", "://store.")

def public_get(path):
    with urllib.request.urlopen(store_origin + path, timeout=30) as r:
        return r.status, r.read(), dict(r.headers)

status, forb_feat = req(player, "GET", "/publisher/api/marketplace/admin/featured")
assert status == 403 and err_code(forb_feat) == "forbidden_publisher", (status, forb_feat)
status, forb_put = req(player, "PUT", "/publisher/api/marketplace/admin/featured",
                       {"items": []}, headers={"Origin": origin})
assert status == 403, (status, forb_put)
print("ok   publisher cannot read or write the admin featured list (403)")

status, saved = req(admin, "PUT", "/publisher/api/marketplace/admin/featured",
                    {"items": [{"app_id": "com.example.rehearsal", "blurb": "Rehearsal pick"}]},
                    headers={"Origin": origin})
assert status == 200 and saved.get("items", [{}])[0].get("blurb") == "Rehearsal pick", (status, saved)
status, admin_feat = req(admin, "GET", "/publisher/api/marketplace/admin/featured")
assert status == 200 and [i.get("app_id") for i in admin_feat.get("items", [])] == ["com.example.rehearsal"], (status, admin_feat)
print("ok   admin featured list round-trips through the proxy")

status, body, _ = public_get("/api/v1/marketplace/featured.json")
featured_doc = json.loads(body)
assert status == 200 and [i.get("app_id") for i in featured_doc.get("items", [])] == ["com.example.rehearsal"], featured_doc
assert featured_doc["items"][0].get("blurb") == "Rehearsal pick", featured_doc
print("ok   public featured.json lists the curated published app")

status, sw_body, sw_headers = public_get("/sw.js")
assert status == 200 and b"playos-store-v" in sw_body, (status, sw_body[:80])
assert sw_headers.get("Content-Type", "").startswith("text/javascript"), sw_headers
assert sw_headers.get("Service-Worker-Allowed") == "/", sw_headers
print("ok   /sw.js is served with worker headers through Caddy")

status, pkg_body, _ = public_get("/packages/com.example.rehearsal/1.0.0/com.example.rehearsal-1.0.0.gpk")
assert status == 200 and len(pkg_body) > 1000, (status, len(pkg_body))

def owner_downloads():
    status, listing = req(player, "GET", "/publisher/api/marketplace/packages?status=published")
    assert status == 200, (status, listing)
    rows = [p for p in listing.get("packages", [])
            if p.get("app_id") == "com.example.rehearsal" and p.get("version") == "1.0.0"]
    assert rows, listing
    return rows[0].get("downloads")

downloads = 0
for _ in range(40):
    downloads = int(owner_downloads() or 0)
    if downloads >= 1:
        break
    time.sleep(0.1)
assert downloads >= 1, downloads
print("ok   downloading the .gpk increments the aggregate counter shown to the owner")

try:
    public_get("/api/v1/marketplace/packages/com.example.rehearsal/1.0.0/stats")
    raise AssertionError("anonymous stats must be rejected")
except urllib.error.HTTPError as e:
    assert e.code == 401, e.code
status, pub_detail, _ = public_get("/api/v1/marketplace/packages/com.example.rehearsal/1.0.0")
pub_pkg = json.loads(pub_detail).get("package", {})
assert "downloads" not in pub_pkg, pub_pkg
print("ok   stats requires authentication and public package detail exposes no downloads")

status, feat_audit = req(admin, "GET",
    "/publisher/api/marketplace/admin/audit?kind=featured_update&limit=5")
assert status == 200 and any(e.get("kind") == "featured_update" for e in feat_audit.get("events") or []), (status, feat_audit)
print("ok   featured list changes are audited as featured_update")

# Sprint 158: display publisher + app-level categories through the proxy and public views.
status, s158 = req(player, "PUT", "/publisher/api/marketplace/apps/com.example.rehearsal/meta",
                   {"publisher": "Rehearsal Studio", "categories": ["sdk-sample", "game"]},
                   headers={"Origin": origin})
assert status == 200, (status, s158)
meta158 = s158.get("metadata", {})
assert meta158.get("publisher") == "Rehearsal Studio", (status, s158)
assert meta158.get("categories") == ["arcade", "game", "sdk-sample"], meta158  # package category arcade unioned with app-level
status, app_view = req(player, "GET", "/publisher/api/marketplace/apps/com.example.rehearsal")
assert status == 200 and app_view.get("metadata", {}).get("publisher") == "Rehearsal Studio", (status, app_view)
status, meta_body, _ = public_get("/api/v1/marketplace/meta.json")
meta_doc = json.loads(meta_body)
entry = (meta_doc.get("apps") or {}).get("com.example.rehearsal", {})
assert entry.get("publisher") == "Rehearsal Studio", entry
assert "game" in entry.get("categories", []) and "sdk-sample" in entry.get("categories", []), entry
status, app_body, _ = public_get("/api/v1/marketplace/apps/com.example.rehearsal")
app_doc = json.loads(app_body)
assert app_doc.get("metadata", {}).get("publisher") == "Rehearsal Studio", app_doc
assert "sdk-sample" in app_doc.get("metadata", {}).get("categories", []), app_doc
print("ok   S158 display publisher and app-level categories round-trip through the proxy and public views")
status, bad_pub = req(player, "PUT", "/publisher/api/marketplace/apps/com.example.rehearsal/meta",
                      {"publisher": "x" * 81}, headers={"Origin": origin})
assert status == 400 and err_code(bad_pub) == "invalid_metadata", (status, bad_pub)
status, bad_cat = req(player, "PUT", "/publisher/api/marketplace/apps/com.example.rehearsal/meta",
                      {"categories": ["Bad Cat"]}, headers={"Origin": origin})
assert status == 400 and err_code(bad_cat) == "invalid_metadata", (status, bad_cat)
print("ok   S158 publisher/category validation errors pass through the proxy")
status, s158_audit = req(admin, "GET", "/publisher/api/marketplace/admin/audit?kind=app_metadata_update&limit=10")
assert status == 200 and any(e.get("kind") == "app_metadata_update" for e in s158_audit.get("events") or []), (status, s158_audit)
print("ok   S158 app metadata change is audited as app_metadata_update")
PYMKT

echo "== cloud definitions reconcile (Sprint 136) =="
"$SCRIPT_DIR/sync-cloud-defs.sh" --dry-run >"$TMP/sync-dry.log" 2>&1 || {
    cat "$TMP/sync-dry.log" >&2; exit 1; }
grep -E '^(plan|summary)' "$TMP/sync-dry.log"
"$SCRIPT_DIR/sync-cloud-defs.sh" >"$TMP/sync.log" 2>&1 || {
    cat "$TMP/sync.log" >&2; exit 1; }
grep -E '^(ok|summary)' "$TMP/sync.log"
"$SCRIPT_DIR/sync-cloud-defs.sh" >"$TMP/sync2.log" 2>&1 || {
    cat "$TMP/sync2.log" >&2; exit 1; }
grep -q 'titles=1' "$TMP/sync2.log" || { cat "$TMP/sync2.log" >&2; exit 1; }
echo "ok   sync-cloud-defs.sh reconcile is idempotent (second run succeeds)"
lb_defs="$(compose exec -T postgres psql -U keycloak -d playos_leaderboards -tAc \
    "select count(*) from leaderboard_defs where title='com.example.rehearsal'" | tr -d '[:space:]')"
[ "${lb_defs:-0}" -eq 1 ] || { echo "FAIL leaderboard_defs rows=${lb_defs:-0} (expected 1)" >&2; exit 1; }
echo "ok   leaderboard_defs has com.example.rehearsal/high"
ach_defs="$(compose exec -T postgres psql -U keycloak -d playos_achievements -tAc \
    "select count(*) from achievement_defs where title='com.example.rehearsal'" | tr -d '[:space:]')"
[ "${ach_defs:-0}" -eq 1 ] || { echo "FAIL achievement_defs rows=${ach_defs:-0} (expected 1)" >&2; exit 1; }
echo "ok   achievement_defs has com.example.rehearsal/first-run"

echo "== cloud leaderboards/achievements round-trip (Sprint 136) =="
SSL_CERT_FILE="$TMP/caddy-root.crt" python3 - "$TMP" "$ORIGIN" <<'PY'
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

tmp, origin = sys.argv[1], sys.argv[2]


def req(method, path, payload=None, token=None):
    data = json.dumps(payload).encode() if payload is not None else None
    r = urllib.request.Request(origin + path, data=data, method=method)
    if payload is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


tok_req = urllib.request.Request(
    origin + "/realms/playos/protocol/openid-connect/token",
    data=urllib.parse.urlencode({
        "grant_type": "password", "client_id": "playos-device",
        "username": "s27-player", "password": "S27-Player-Pass-1!",
        "scope": "openid"}).encode(),
    headers={"Content-Type": "application/x-www-form-urlencoded"})
with urllib.request.urlopen(tok_req, timeout=25) as r:
    access = json.loads(r.read().decode())["access_token"]

status, lb_ticket_doc = req("POST", "/api/v1/tickets",
    {"service": "leaderboards", "title": "com.example.rehearsal"}, access)
assert status == 200 and lb_ticket_doc.get("ticket"), (status, lb_ticket_doc)
lb_ticket = lb_ticket_doc["ticket"]

status, boards = req("GET", "/api/v1/leaderboards/com.example.rehearsal", token=lb_ticket)
assert status == 200 and [b["id"] for b in boards.get("boards", [])] == ["high"], (status, boards)
status, submitted = req("POST", "/api/v1/leaderboards/com.example.rehearsal/high/scores",
    {"score": 123.0}, lb_ticket)
assert status == 200 and submitted.get("improved") is True \
    and submitted.get("personal_best") == 123 and submitted.get("rank") == 1, (status, submitted)
status, again = req("POST", "/api/v1/leaderboards/com.example.rehearsal/high/scores",
    {"score": 50.0}, lb_ticket)
assert status == 200 and again.get("improved") is False \
    and again.get("personal_best") == 123, (status, again)
status, view = req("GET",
    "/api/v1/leaderboards/com.example.rehearsal/high?limit=10&around=1", token=lb_ticket)
assert status == 200 and view.get("total") == 1 \
    and view["entries"][0]["is_me"] is True \
    and view["entries"][0]["score"] == 123, (status, view)
print("ok   leaderboards: ticket -> definitions -> best-only submit -> leaderboard view")

status, ach_ticket_doc = req("POST", "/api/v1/tickets",
    {"service": "achievements", "title": "com.example.rehearsal"}, access)
assert status == 200 and ach_ticket_doc.get("ticket"), (status, ach_ticket_doc)
ach_ticket = ach_ticket_doc["ticket"]
status, unlocked = req("POST",
    "/api/v1/achievements/com.example.rehearsal/first-run/unlock", {}, ach_ticket)
assert status == 200 and unlocked.get("unlocked") is True \
    and unlocked.get("first_time") is True, (status, unlocked)
status, again = req("POST",
    "/api/v1/achievements/com.example.rehearsal/first-run/unlock", {}, ach_ticket)
assert status == 200 and again.get("first_time") is False, (status, again)
status, listing = req("GET", "/api/v1/achievements/com.example.rehearsal", token=ach_ticket)
items = {a["id"]: a for a in listing.get("achievements", [])}
assert status == 200 and "first-run" in items \
    and items["first-run"]["unlocked"] is True \
    and items["first-run"]["unlocked_at"], (status, listing)
print("ok   achievements: ticket -> unlock idempotent -> list shows unlocked")
PY

echo
echo "PASS: local public-stack rehearsal completed"
