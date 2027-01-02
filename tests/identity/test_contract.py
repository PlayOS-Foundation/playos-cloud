#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Sprint 27 identity contract tests for the PlayOS realm.

Covers:
- OIDC discovery and advertised capabilities
- playos-web authorization code + PKCE S256 (positive and negative cases)
- playos-device OAuth 2.0 device authorization grant (interval/expires_in/claims)
- playos-device password grant compatibility for Sprint 25
- playos-cli public device-grant client + claims (Sprint 126)
- required claims in both ID and access tokens for both clients
- role separation (player vs admin, default role for new users)
- social IdP configuration and trustEmail=false
- verified-email negative fixture (no auto-link with email_verified=false)
- optional second tenant realm check (SECOND_REALM / SECOND_TENANT)

Environment (loaded from identity/.env when present):
  KEYCLOAK_BASE (default http://localhost:8080)
  REALM_NAME (default playos)
  PLAYOS_TENANT (default playos)
  KC_BOOTSTRAP_ADMIN_USERNAME/ KC_BOOTSTRAP_ADMIN_PASSWORD
    (or KC_ADMIN_USERNAME / KC_ADMIN_PASSWORD)
"""

import base64
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IDENTITY_DIR = ROOT / "identity"


def _load_env_file():
    path = Path(os.environ.get("PLAYOS_ENV_FILE", str(IDENTITY_DIR / ".env")))
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key.strip(), value)


_load_env_file()

KEYCLOAK_BASE = os.environ.get("KEYCLOAK_BASE", "").rstrip("/") or (
    "http://localhost:" + os.environ.get("KEYCLOAK_PORT", "8080")
)
# Sprint 103: public deployments block /admin/* at Caddy, so admin API calls
# may target the host-local Keycloak listener with the public Host header while
# discovery/browser flows keep using KEYCLOAK_BASE.
KEYCLOAK_ADMIN_BASE = (
    os.environ.get("KEYCLOAK_ADMIN_BASE", "").rstrip("/") or KEYCLOAK_BASE
)
KEYCLOAK_ADMIN_HOST = os.environ.get("KEYCLOAK_ADMIN_HOST", "").strip()
PLAYOS_WEB_ORIGIN = os.environ.get("PLAYOS_WEB_ORIGIN", "").rstrip("/")
AUTOMATION_CLIENT_ID = os.environ.get("KC_AUTOMATION_CLIENT_ID", "")
AUTOMATION_CLIENT_SECRET = os.environ.get("KC_AUTOMATION_CLIENT_SECRET", "")
SMTP_ENABLED = bool(os.environ.get("SMTP_HOST") and os.environ.get("SMTP_FROM"))
REALM = os.environ.get("REALM_NAME", "playos")
TENANT = os.environ.get("PLAYOS_TENANT", "playos")
SECOND_REALM = os.environ.get("SECOND_REALM", "")
SECOND_TENANT = os.environ.get("SECOND_TENANT", "")

ADMIN_USER = os.environ.get("KC_ADMIN_USERNAME") or os.environ.get(
    "KC_BOOTSTRAP_ADMIN_USERNAME", ""
)
ADMIN_PASS = os.environ.get("KC_ADMIN_PASSWORD") or os.environ.get(
    "KC_BOOTSTRAP_ADMIN_PASSWORD", ""
)

PLAYER_USER = "s27-player"
PLAYER_EMAIL = "s27-player@example.com"
PLAYER_PASS = os.environ.get("S27_PLAYER_PASSWORD", "S27-Player-Pass-1!")
ADMIN_USER_S27 = "s27-admin"
ADMIN_EMAIL_S27 = "s27-admin@example.com"
ADMIN_PASS_S27 = os.environ.get("S27_ADMIN_PASSWORD", "S27-Admin-Pass-1!")
DEFAULT_USER = "s27-default"
DEFAULT_EMAIL = "s27-default@example.com"
DEFAULT_PASS = os.environ.get("S27_DEFAULT_PASSWORD", "S27-Default-Pass-1!")

WEB_REDIRECT_URI = (PLAYOS_WEB_ORIGIN or "http://localhost:3000") + "/auth/callback"
REQUIRED_CLAIMS = (
    "sub",
    "email",
    "email_verified",
    "preferred_username",
    "roles",
    "tenant",
)


class StopRedirect(Exception):
    def __init__(self, url, code=None):
        super().__init__(url)
        self.url = url
        self.code = code


class CaptureRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects inside Keycloak, but capture redirects that leave it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Follow only Keycloak's own realm/resource endpoints. The public
        # deployment shares one hostname with the BFF, so a redirect to
        # https://auth.playos.dev/auth/callback must be captured even though it
        # shares the KEYCLOAK_BASE prefix.
        if not (newurl.startswith(KEYCLOAK_BASE + "/realms/") or
                newurl.startswith(KEYCLOAK_BASE + "/resources/")):
            raise StopRedirect(newurl, code)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class LocalCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Keycloak marks cookies Secure; allow them over plain-http localhost."""

    def return_ok_secure(self, cookie, request):
        return True


def new_opener():
    jar = http.cookiejar.CookieJar(policy=LocalCookiePolicy())
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), CaptureRedirectHandler()
    )


def realm_url(realm=None):
    return f"{KEYCLOAK_BASE}/realms/{realm or REALM}"


def decode_jwt(token):
    parts = token.split(".")
    assert len(parts) == 3, "not a JWT"
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def discover(realm=None):
    url = realm_url(realm) + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=15) as resp:
        return json.load(resp)


def http_request(method, url, data=None, token=None, form=False, opener=None, headers=None):
    hdrs = dict(headers or {})
    body = None
    if token:
        hdrs["Authorization"] = "Bearer " + token
    if form:
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(data or {}).encode()
    elif data is not None:
        hdrs["Content-Type"] = "application/json"
        body = json.dumps(data).encode()
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    op = opener or urllib.request.build_opener()
    try:
        with op.open(req, timeout=20) as resp:
            raw = resp.read()
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def json_request(method, url, data=None, token=None, form=False, opener=None,
                 headers=None):
    status, raw = http_request(
        method, url, data=data, token=token, form=form, opener=opener,
        headers=headers,
    )
    try:
        parsed = json.loads(raw.decode()) if raw else None
    except ValueError:
        parsed = raw.decode(errors="replace")
    return status, parsed


class AdminClient:
    def __init__(self):
        self._token = ""
        self._exp = 0.0

    @staticmethod
    def headers():
        if not KEYCLOAK_ADMIN_HOST:
            return None
        return {
            "Host": KEYCLOAK_ADMIN_HOST,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": KEYCLOAK_ADMIN_HOST,
        }

    def token(self):
        if self._token and time.time() < self._exp:
            return self._token
        if AUTOMATION_CLIENT_ID and AUTOMATION_CLIENT_SECRET:
            status, body = json_request(
                "POST",
                f"{KEYCLOAK_ADMIN_BASE}/realms/master/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": AUTOMATION_CLIENT_ID,
                    "client_secret": AUTOMATION_CLIENT_SECRET,
                },
                form=True,
                headers=self.headers(),
            )
            if status == 200 and "access_token" in body:
                self._token = body["access_token"]
                self._exp = time.time() + 30
                return self._token
        if not ADMIN_USER or not ADMIN_PASS:
            raise unittest.SkipTest(
                "admin credentials not configured "
                "(KC_AUTOMATION_CLIENT_ID/KC_AUTOMATION_CLIENT_SECRET or "
                "KC_BOOTSTRAP_ADMIN_*/KC_ADMIN_*)"
            )
        status, body = json_request(
            "POST",
            f"{KEYCLOAK_ADMIN_BASE}/realms/master/protocol/openid-connect/token",
            data={
                "username": ADMIN_USER,
                "password": ADMIN_PASS,
                "grant_type": "password",
                "client_id": "admin-cli",
            },
            form=True,
            headers=self.headers(),
        )
        assert status == 200 and "access_token" in body, f"admin token failed: {status}"
        self._token = body["access_token"]
        self._exp = time.time() + 30
        return self._token

    def api(self, method, path, data=None, realm=None):
        target = REALM if realm is None else realm
        base = f"{KEYCLOAK_ADMIN_BASE}/admin/realms"
        if target:
            base += f"/{urllib.parse.quote(target)}"
        return json_request(method, base + path, data=data, token=self.token(),
                            headers=self.headers())

    def ensure_user(self, username, email, password, roles=(), realm=None):
        target = realm or REALM
        status, users = self.api(
            "GET",
            "/users?username=" + urllib.parse.quote(username) + "&exact=true",
            realm=target,
        )
        assert status == 200, f"list users failed: {status}"
        if users:
            uid = users[0]["id"]
        else:
            status, _ = self.api(
                "POST",
                "/users",
                data={
                    "username": username,
                    "email": email,
                    "enabled": True,
                    "emailVerified": True,
                    "firstName": username,
                    "lastName": "Tester",
                },
                realm=target,
            )
            assert status in (201, 204), f"create user failed: {status}"
            status, users = self.api(
                "GET",
                "/users?username=" + urllib.parse.quote(username) + "&exact=true",
                realm=target,
            )
            uid = users[0]["id"]

        status, user = self.api("GET", f"/users/{uid}", realm=target)
        assert status == 200
        user["enabled"] = True
        user["emailVerified"] = True
        user["email"] = email
        self.api("PUT", f"/users/{uid}", data=user, realm=target)
        status, _ = self.api(
            "PUT",
            f"/users/{uid}/reset-password",
            data={"type": "password", "value": password, "temporary": False},
            realm=target,
        )
        assert status == 204, f"reset password failed: {status}"

        roles = list(roles)
        if roles:
            reps = []
            for role_name in roles:
                status, role = self.api("GET", f"/roles/{role_name}", realm=target)
                assert status == 200, f"role {role_name} lookup failed: {status}"
                reps.append(role)
            status, _ = self.api(
                "POST", f"/users/{uid}/role-mappings/realm", data=reps, realm=target
            )
            assert status in (204, 200), f"assign roles failed: {status}"
        return uid


ADMIN = AdminClient()


def _form_fields(page):
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page, flags=re.S):
        name = re.search(r'name="([^"]+)"', tag)
        if not name:
            continue
        value = re.search(r'value="([^"]*)"', tag)
        fields[html.unescape(name.group(1))] = (
            html.unescape(value.group(1)) if value else ""
        )
    return fields


def _form_action(page, form_id=None, marker=None):
    for match in re.finditer(r"<form[^>]*>", page, flags=re.S):
        tag = match.group(0)
        if form_id and f'id="{form_id}"' not in tag:
            continue
        if marker and marker not in page[match.start() :]:
            continue
        action = re.search(r'action="([^"]+)"', tag)
        if action:
            return html.unescape(action.group(1))
    return None


def _open(opener, req_or_url):
    try:
        with opener.open(req_or_url, timeout=20) as resp:
            return resp.status, resp.geturl(), resp.read().decode(errors="replace")
    except StopRedirect as stop:
        return 302, stop.url, ""


def browser_login(auth_url, username, password, opener=None):
    """Follow Keycloak's login form; stop at an external redirect."""
    opener = opener or new_opener()
    status, url, page = _open(opener, auth_url)
    for _ in range(8):
        if "kc-form-login" in page:
            action = _form_action(page, form_id="kc-form-login")
            assert action, "login form action not found"
            action = urllib.parse.urljoin(url, action)
            fields = _form_fields(page)
            fields.update(
                {
                    "username": username,
                    "password": password,
                    "credentialId": fields.get("credentialId", ""),
                }
            )
            req = urllib.request.Request(
                action,
                data=urllib.parse.urlencode(fields).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            status, url, page = _open(opener, req)
            continue
        if url.startswith(KEYCLOAK_BASE) and "login-actions" in url and "<form" in page:
            # Consent / first-broker-login / required-action forms.
            return url, page, opener
        return url, page, opener
    return url, page, opener


def parse_redirect_params(url):
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query)


def pkce_pair():
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def authorize_and_login(username, password, extra_params=None):
    discovery = discover()
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    params = {
        "client_id": "playos-web",
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": WEB_REDIRECT_URI,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if extra_params:
        params.update(extra_params)
    auth_url = discovery["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)
    final_url, page, opener = browser_login(auth_url, username, password)
    return discovery, verifier, state, final_url, page, opener


def exchange_code(discovery, code, verifier):
    return json_request(
        "POST",
        discovery["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "client_id": "playos-web",
            "code": code,
            "redirect_uri": WEB_REDIRECT_URI,
            "code_verifier": verifier,
        },
        form=True,
    )


def password_grant(username, password, client_id="playos-device", realm=None):
    discovery = discover(realm)
    return json_request(
        "POST",
        discovery["token_endpoint"],
        data={
            "grant_type": "password",
            "client_id": client_id,
            "username": username,
            "password": password,
            "scope": "openid profile email",
        },
        form=True,
    )


def assert_claims(test, token, username, expected_roles=(), forbidden_roles=(), tenant=None):
    claims = decode_jwt(token)
    for claim in REQUIRED_CLAIMS:
        test.assertIn(claim, claims, f"missing claim {claim}")
    test.assertEqual(claims["preferred_username"], username)
    test.assertIsInstance(claims["email_verified"], bool)
    test.assertIsInstance(claims["roles"], list)
    test.assertEqual(claims["tenant"], tenant or TENANT)
    for role in expected_roles:
        test.assertIn(role, claims["roles"])
    for role in forbidden_roles:
        test.assertNotIn(role, claims["roles"])
    test.assertTrue(claims["sub"])
    return claims


def setUpModule():
    if not KEYCLOAK_BASE:
        raise unittest.SkipTest("KEYCLOAK_BASE not configured")
    try:
        discovery = discover()
    except Exception as exc:  # pragma: no cover - environment failure
        raise unittest.SkipTest(f"Keycloak not reachable at {KEYCLOAK_BASE}: {exc}")
    if discovery.get("issuer") != realm_url():
        raise unittest.SkipTest(
            f"discovery issuer {discovery.get('issuer')} does not match {realm_url()}; "
            "run the tests against the configured KC_HOSTNAME"
        )
    ADMIN.ensure_user(PLAYER_USER, PLAYER_EMAIL, PLAYER_PASS, roles=["player"])
    ADMIN.ensure_user(ADMIN_USER_S27, ADMIN_EMAIL_S27, ADMIN_PASS_S27, roles=["admin"])
    ADMIN.ensure_user(DEFAULT_USER, DEFAULT_EMAIL, DEFAULT_PASS, roles=[])


class DiscoveryTests(unittest.TestCase):
    def test_discovery_contract(self):
        discovery = discover()
        self.assertEqual(discovery["issuer"], realm_url())
        for endpoint in (
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "jwks_uri",
            "device_authorization_endpoint",
        ):
            self.assertIn(endpoint, discovery)
            self.assertTrue(discovery[endpoint].startswith(KEYCLOAK_BASE))
        self.assertIn("S256", discovery.get("code_challenge_methods_supported", []))
        self.assertIn(
            "urn:ietf:params:oauth:grant-type:device_code",
            discovery.get("grant_types_supported", []),
        )


class WebPkceTests(unittest.TestCase):
    def test_pkce_s256_positive_and_claims(self):
        discovery, verifier, state, final_url, page, _ = authorize_and_login(
            PLAYER_USER, PLAYER_PASS
        )
        params = parse_redirect_params(final_url)
        self.assertNotIn("error", params, f"unexpected error: {final_url} {page[:300]}")
        self.assertEqual(params.get("state", [None])[0], state)
        code = params.get("code", [None])[0]
        self.assertTrue(code, f"no authorization code in {final_url}")

        status, tokens = exchange_code(discovery, code, verifier)
        self.assertEqual(status, 200, f"token exchange failed: {tokens}")
        self.assertIn("access_token", tokens)
        self.assertIn("id_token", tokens)
        assert_claims(
            self,
            tokens["access_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )
        assert_claims(
            self,
            tokens["id_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )

    def test_pkce_missing_challenge_rejected(self):
        discovery = discover()
        params = urllib.parse.urlencode(
            {
                "client_id": "playos-web",
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": WEB_REDIRECT_URI,
                "state": "neg-missing",
            }
        )
        status, url, _ = _open(
            new_opener(), discovery["authorization_endpoint"] + "?" + params
        )
        self.assertEqual(status, 302)
        query = parse_redirect_params(url)
        self.assertEqual(query.get("error", [None])[0], "invalid_request")
        description = query.get("error_description", [""])[0]
        self.assertIn("code_challenge", description)

    def test_pkce_plain_rejected(self):
        discovery = discover()
        params = urllib.parse.urlencode(
            {
                "client_id": "playos-web",
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": WEB_REDIRECT_URI,
                "state": "neg-plain",
                "code_challenge": "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghij",
                "code_challenge_method": "plain",
            }
        )
        status, url, _ = _open(
            new_opener(), discovery["authorization_endpoint"] + "?" + params
        )
        self.assertEqual(status, 302)
        query = parse_redirect_params(url)
        self.assertEqual(query.get("error", [None])[0], "invalid_request")
        self.assertIn("challenge", query.get("error_description", [""])[0].lower())

    def test_pkce_wrong_verifier_rejected(self):
        discovery, verifier, state, final_url, _, _ = authorize_and_login(
            PLAYER_USER, PLAYER_PASS
        )
        code = parse_redirect_params(final_url)["code"][0]
        status, body = exchange_code(
            discovery, code, "wrong-verifier-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        )
        self.assertEqual(status, 400, f"expected rejection, got {status} {body}")
        self.assertEqual(body.get("error"), "invalid_grant")


class DeviceGrantTests(unittest.TestCase):
    def test_device_grant_flow_and_claims(self):
        discovery = discover()
        status, start = json_request(
            "POST",
            discovery["device_authorization_endpoint"],
            data={"client_id": "playos-device", "scope": "openid profile email"},
            form=True,
        )
        self.assertEqual(status, 200, f"device start failed: {start}")
        for key in ("device_code", "user_code", "verification_uri", "expires_in", "interval"):
            self.assertIn(key, start)
        self.assertGreaterEqual(start["interval"], 5, "device polling interval below RFC 8628")
        self.assertEqual(start["expires_in"], 600, "device-code lifespan target is 600s")
        self.assertRegex(start["user_code"], r"^[A-Z0-9]{4}-[A-Z0-9]{4}$")

        verification_url = start.get("verification_uri_complete") or (
            start["verification_uri"] + "?user_code=" + start["user_code"]
        )
        final_url, page, opener = browser_login(verification_url, PLAYER_USER, PLAYER_PASS)
        # Complete the device authorization consent screen.
        action = _form_action(page, marker='name="accept"')
        if action:
            action = urllib.parse.urljoin(final_url, action)
            fields = _form_fields(page)
            fields["accept"] = "Yes"
            req = urllib.request.Request(
                action,
                data=urllib.parse.urlencode(fields).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            _, final_url, page = _open(opener, req)
        self.assertIn("Device", page, "device consent/status page not reached")

        tokens = None
        for _ in range(10):
            status, body = json_request(
                "POST",
                discovery["token_endpoint"],
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "client_id": "playos-device",
                    "device_code": start["device_code"],
                },
                form=True,
            )
            if status == 200:
                tokens = body
                break
            self.assertIn(body.get("error"), ("authorization_pending", "slow_down"), body)
            time.sleep(1)
        self.assertIsNotNone(tokens, "device grant did not complete")
        self.assertIn("access_token", tokens)
        self.assertIn("id_token", tokens)
        self.assertIn("refresh_token", tokens)
        assert_claims(
            self,
            tokens["access_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )
        assert_claims(
            self,
            tokens["id_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )

    def test_password_grant_for_s25_device_client(self):
        status, tokens = password_grant(PLAYER_USER, PLAYER_PASS)
        self.assertEqual(status, 200, f"password grant failed: {tokens}")
        self.assertIn("access_token", tokens)
        self.assertIn("id_token", tokens)
        assert_claims(
            self,
            tokens["access_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )
        assert_claims(
            self,
            tokens["id_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )


class PlayOsCliClientTests(unittest.TestCase):
    """Sprint 126: public playos-cli device-grant client for SDK publishing."""

    def test_cli_client_configuration(self):
        status, clients = ADMIN.api("GET", "/clients?clientId=playos-cli")
        self.assertEqual(status, 200)
        self.assertTrue(clients, "playos-cli client missing")
        client = clients[0]
        self.assertTrue(client.get("publicClient"), "playos-cli must be public")
        self.assertFalse(client.get("standardFlowEnabled", True))
        self.assertFalse(client.get("directAccessGrantsEnabled", True))
        self.assertFalse(client.get("serviceAccountsEnabled", True))
        attrs = client.get("attributes") or {}
        self.assertIn(str(attrs.get("oauth2.device.authorization.grant.enabled", "")).lower(), ("true",))
        self.assertFalse(client.get("redirectUris") or [], "playos-cli must not have redirect URIs")
        self.assertFalse(client.get("webOrigins") or [], "playos-cli must not have web origins")
        names = {m.get("name") for m in client.get("protocolMappers", [])}
        for required in ("preferred username", "email", "email verified", "tenant", "realm roles"):
            self.assertIn(required, names, f"playos-cli mapper missing: {required}")

    def test_cli_device_grant_flow_and_claims(self):
        discovery = discover()
        status, start = json_request(
            "POST",
            discovery["device_authorization_endpoint"],
            data={"client_id": "playos-cli", "scope": "openid profile email"},
            form=True,
        )
        self.assertEqual(status, 200, f"device start failed: {start}")
        for key in ("device_code", "user_code", "verification_uri", "expires_in", "interval"):
            self.assertIn(key, start)
        verification_url = start.get("verification_uri_complete") or (
            start["verification_uri"] + "?user_code=" + start["user_code"]
        )
        final_url, page, opener = browser_login(verification_url, PLAYER_USER, PLAYER_PASS)
        action = _form_action(page, marker='name="accept"')
        if action:
            action = urllib.parse.urljoin(final_url, action)
            fields = _form_fields(page)
            fields["accept"] = "Yes"
            req = urllib.request.Request(
                action,
                data=urllib.parse.urlencode(fields).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            _, final_url, page = _open(opener, req)

        tokens = None
        for _ in range(10):
            status, body = json_request(
                "POST",
                discovery["token_endpoint"],
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "client_id": "playos-cli",
                    "device_code": start["device_code"],
                },
                form=True,
            )
            if status == 200:
                tokens = body
                break
            self.assertIn(body.get("error"), ("authorization_pending", "slow_down"), body)
            time.sleep(1)
        self.assertIsNotNone(tokens, "playos-cli device grant did not complete")
        self.assertIn("access_token", tokens)
        self.assertIn("id_token", tokens)
        self.assertIn("refresh_token", tokens)
        assert_claims(
            self,
            tokens["access_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )
        assert_claims(
            self,
            tokens["id_token"],
            PLAYER_USER,
            expected_roles=["player"],
            forbidden_roles=["admin", "publisher"],
        )


class RoleTests(unittest.TestCase):
    def test_admin_role_distinguished_from_player(self):
        status, tokens = password_grant(ADMIN_USER_S27, ADMIN_PASS_S27)
        self.assertEqual(status, 200, f"admin password grant failed: {tokens}")
        claims = assert_claims(
            self,
            tokens["access_token"],
            ADMIN_USER_S27,
            expected_roles=["admin"],
            forbidden_roles=["publisher"],
        )
        self.assertIn("admin", claims["roles"])

        status, player_tokens = password_grant(PLAYER_USER, PLAYER_PASS)
        self.assertEqual(status, 200)
        player_claims = decode_jwt(player_tokens["access_token"])
        self.assertNotIn("admin", player_claims["roles"])

    def test_default_role_is_player_only(self):
        status, tokens = password_grant(DEFAULT_USER, DEFAULT_PASS)
        self.assertEqual(status, 200, f"default user password grant failed: {tokens}")
        assert_claims(
            self,
            tokens["access_token"],
            DEFAULT_USER,
            expected_roles=["player", "earlybird"],
            forbidden_roles=["admin", "publisher"],
        )


class RegistrationClientTests(unittest.TestCase):
    """Sprint 101: playos-accountd service account is least-privilege."""

    def test_service_account_client_and_roles(self):
        status, clients = ADMIN.api("GET", "/clients?clientId=playos-accountd")
        self.assertEqual(status, 200)
        self.assertTrue(clients, "playos-accountd client missing")
        client = clients[0]
        self.assertFalse(client.get("publicClient", True))
        self.assertTrue(client.get("serviceAccountsEnabled", False))
        self.assertFalse(client.get("standardFlowEnabled", True))
        self.assertFalse(client.get("directAccessGrantsEnabled", True))
        cid = client["id"]
        status, sa = ADMIN.api("GET", f"/clients/{cid}/service-account-user")
        self.assertEqual(status, 200, f"service account user: {sa}")
        status, rm_clients = ADMIN.api(
            "GET", "/clients?clientId=" + urllib.parse.quote("realm-management")
        )
        self.assertEqual(status, 200)
        rm_id = rm_clients[0]["id"]
        status, mappings = ADMIN.api(
            "GET", f"/users/{sa['id']}/role-mappings/clients/{rm_id}"
        )
        self.assertEqual(status, 200)
        names = {r["name"] for r in mappings}
        self.assertEqual(names, {"manage-users", "view-users", "view-realm"})
        status, scopes = ADMIN.api("GET", f"/clients/{cid}/default-client-scopes")
        self.assertEqual(status, 200, f"default client scopes: {scopes}")
        scope_names = {s["name"] for s in (scopes or [])}
        self.assertIn("kc-admin-api", scope_names,
                      "playos-accountd needs kc-admin-api for Admin REST (Keycloak 26.8)")
        secret = os.environ.get("ACCOUNTD_CLIENT_SECRET", "")
        if secret:
            status, body = json_request(
                "POST",
                f"{KEYCLOAK_BASE}/realms/{REALM}/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "playos-accountd",
                    "client_secret": secret,
                },
                form=True,
            )
            self.assertEqual(status, 200, f"service account token failed: {status}")


class RealmHardeningTests(unittest.TestCase):
    """Sprint 103 public baseline: brute-force/password policy + origin-only client."""

    def test_realm_hardening_fields(self):
        status, realm = ADMIN.api("GET", "", realm=REALM)
        self.assertEqual(status, 200, f"realm lookup failed: {status}")
        self.assertTrue(realm.get("registrationAllowed"))
        self.assertTrue(realm.get("bruteForceProtected"))
        self.assertEqual(realm.get("failureFactor"), 10)
        self.assertEqual(realm.get("passwordPolicy"), "length(12)")
        self.assertEqual(realm.get("verifyEmail"), SMTP_ENABLED)
        self.assertEqual(realm.get("resetPasswordAllowed"), SMTP_ENABLED)
        self.assertTrue(realm.get("eventsEnabled"))
        self.assertTrue(realm.get("adminEventsEnabled"))
        self.assertFalse(realm.get("adminEventsDetailsEnabled"))
        self.assertEqual(realm.get("sslRequired"), "external")

    def test_web_client_matches_configured_origin(self):
        status, clients = ADMIN.api(
            "GET", "/clients?clientId=playos-web", realm=REALM
        )
        self.assertEqual(status, 200)
        self.assertTrue(clients, "playos-web client missing")
        client = clients[0]
        redirect_uris = client.get("redirectUris") or []
        web_origins = client.get("webOrigins") or []
        if not PLAYOS_WEB_ORIGIN:
            self.skipTest("PLAYOS_WEB_ORIGIN not configured")
        self.assertIn(f"{PLAYOS_WEB_ORIGIN}/auth/callback", redirect_uris)
        self.assertIn(PLAYOS_WEB_ORIGIN, web_origins)
        if "localhost" not in PLAYOS_WEB_ORIGIN and "127.0.0.1" not in PLAYOS_WEB_ORIGIN:
            self.assertFalse(
                [u for u in redirect_uris if "localhost" in u or "127.0.0.1" in u],
                f"localhost redirect URI present on public client: {redirect_uris}",
            )
            self.assertFalse(
                [u for u in web_origins if "localhost" in u or "127.0.0.1" in u],
                f"localhost web origin present on public client: {web_origins}",
            )


class HardeningTests(unittest.TestCase):
    """Sprint 120: master automation client, master realm hardening, admin TOTP."""

    def test_automation_client_is_master_service_account(self):
        if not (AUTOMATION_CLIENT_ID and AUTOMATION_CLIENT_SECRET):
            self.skipTest("automation client not configured")
        status, clients = ADMIN.api(
            "GET",
            "/clients?clientId=" + urllib.parse.quote(AUTOMATION_CLIENT_ID),
            realm="master",
        )
        self.assertEqual(status, 200)
        self.assertTrue(clients, "automation client missing in master realm")
        client = clients[0]
        self.assertTrue(client.get("serviceAccountsEnabled"))
        self.assertFalse(client.get("publicClient"))
        self.assertFalse(client.get("directAccessGrantsEnabled"))

    def test_master_realm_hardened(self):
        if not (AUTOMATION_CLIENT_ID and AUTOMATION_CLIENT_SECRET):
            self.skipTest("automation client not configured")
        status, realm = ADMIN.api("GET", "", realm="master")
        self.assertEqual(status, 200)
        self.assertTrue(realm.get("bruteForceProtected"))
        self.assertEqual(realm.get("passwordPolicy"), "length(12)")
        self.assertTrue(realm.get("eventsEnabled"))
        self.assertTrue(realm.get("adminEventsEnabled"))

    def test_master_admin_requires_totp_setup(self):
        if not (AUTOMATION_CLIENT_ID and AUTOMATION_CLIENT_SECRET):
            self.skipTest("automation client not configured")
        admin_user = os.environ.get("KC_ADMIN_USERNAME") or os.environ.get(
            "KC_BOOTSTRAP_ADMIN_USERNAME", ""
        )
        self.assertTrue(admin_user, "admin username not configured")
        status, users = ADMIN.api(
            "GET",
            "/users?username=" + urllib.parse.quote(admin_user) + "&exact=true",
            realm="master",
        )
        self.assertEqual(status, 200)
        self.assertTrue(users, f"master admin {admin_user} missing")
        self.assertIn("CONFIGURE_TOTP", users[0].get("requiredActions") or [])


class SocialIdpTests(unittest.TestCase):
    def test_google_and_github_configured_without_trust_email(self):
        status, providers = ADMIN.api("GET", "/identity-provider/instances")
        self.assertEqual(status, 200)
        by_alias = {p["alias"]: p for p in providers}
        for alias, provider_id, client_env in (
            ("google", "google", "GOOGLE_CLIENT_ID"),
            ("github", "github", "GITHUB_CLIENT_ID"),
        ):
            self.assertIn(alias, by_alias, f"missing {alias} identity provider")
            provider = by_alias[alias]
            self.assertEqual(provider["providerId"], provider_id)
            self.assertFalse(
                provider.get("trustEmail"),
                f"{alias}: trustEmail must stay false (explicit linking)",
            )
            configured = bool(os.environ.get(client_env, "")) and bool(
                os.environ.get(client_env.replace("_ID", "_SECRET"), "")
            )
            self.assertEqual(
                provider.get("enabled"),
                configured,
                f"{alias}: enabled state should follow configured credentials",
            )
            if configured:
                self.assertEqual(
                    provider["config"].get("clientId"),
                    os.environ[client_env],
                )
            # Never expose secret values in test output.
            self.assertNotIn("clientSecret", provider.get("config", {}))


class VerifiedEmailNegativeTests(unittest.TestCase):
    """Broker login with email_verified=false must not auto-link an existing account."""

    SRC_REALM = "playos-broker-unverified"
    IDP_ALIAS = "mock-unverified"
    SRC_USER = "s27-unverified"
    SRC_PASS = "S27-Unverified-Pass-1!"
    SRC_EMAIL = PLAYER_EMAIL
    BROKER_CLIENT_ID = "playos-broker"
    broker_secret = None

    def setUp(self):
        if os.environ.get("SKIP_BROKER_TEST") == "1":
            raise unittest.SkipTest(
                "SKIP_BROKER_TEST=1 (server-side broker callback needs a publicly trusted cert)"
            )
        # Ensure existing player account is present.
        self.player_uid = ADMIN.ensure_user(
            PLAYER_USER, PLAYER_EMAIL, PLAYER_PASS, roles=["player"]
        )
        self._create_source_realm()
        self._create_idp()

    def tearDown(self):
        ADMIN.api("DELETE", f"/identity-provider/instances/{self.IDP_ALIAS}")
        ADMIN.api("DELETE", "", realm=self.SRC_REALM)

    def _create_source_realm(self):
        status, _ = ADMIN.api("DELETE", "", realm=self.SRC_REALM)
        realm = {
            "realm": self.SRC_REALM,
            "enabled": True,
            "sslRequired": "external",
            "registrationAllowed": False,
        }
        status, body = ADMIN.api("POST", "", data=realm, realm="")
        # POST /admin/realms (realm="" produces /admin/realms)
        if status not in (201, 204):
            raise AssertionError(f"create source realm failed: {status} {body}")
        # Confidential broker client in the source realm.
        client = {
            "clientId": self.BROKER_CLIENT_ID,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": [
                f"{KEYCLOAK_BASE}/realms/{REALM}/broker/{self.IDP_ALIAS}/endpoint"
            ],
            "webOrigins": [],
        }
        status, body = ADMIN.api("POST", "/clients", data=client, realm=self.SRC_REALM)
        self.assertIn(status, (201, 204), f"create source client failed: {status} {body}")
        status, clients = ADMIN.api(
            "GET",
            "/clients?clientId=" + urllib.parse.quote(self.BROKER_CLIENT_ID),
            realm=self.SRC_REALM,
        )
        self.assertEqual(status, 200)
        client_id = clients[0]["id"]
        status, secret_body = ADMIN.api(
            "POST", f"/clients/{client_id}/client-secret", data={}, realm=self.SRC_REALM
        )
        self.assertEqual(status, 200, f"client secret generation failed: {status}")
        self.broker_secret = secret_body["value"]
        # Source user: same email as the existing PlayOS player, email NOT verified.
        ADMIN.ensure_user(
            self.SRC_USER, self.SRC_EMAIL, self.SRC_PASS, roles=[], realm=self.SRC_REALM
        )
        status, users = ADMIN.api(
            "GET",
            "/users?username=" + urllib.parse.quote(self.SRC_USER) + "&exact=true",
            realm=self.SRC_REALM,
        )
        self.assertEqual(status, 200)
        user = users[0]
        user["emailVerified"] = False
        status, _ = ADMIN.api(
            "PUT", f"/users/{user['id']}", data=user, realm=self.SRC_REALM
        )
        self.assertEqual(status, 204)

    def _create_idp(self):
        src = f"{KEYCLOAK_BASE}/realms/{self.SRC_REALM}"
        idp = {
            "alias": self.IDP_ALIAS,
            "providerId": "oidc",
            "enabled": True,
            "trustEmail": False,
            "storeToken": False,
            "firstBrokerLoginFlowAlias": "first broker login",
            "config": {
                "authorizationUrl": src + "/protocol/openid-connect/auth",
                "tokenUrl": src + "/protocol/openid-connect/token",
                "userInfoUrl": src + "/protocol/openid-connect/userinfo",
                "jwksUrl": src + "/protocol/openid-connect/certs",
                "issuer": src,
                "clientId": self.BROKER_CLIENT_ID,
                "clientSecret": self.broker_secret,
                "defaultScope": "openid profile email",
                "validateSignature": "false",
                "useJwksUrl": "true",
            },
        }
        status, body = ADMIN.api(
            "POST", "/identity-provider/instances", data=idp
        )
        self.assertIn(status, (201, 204), f"create mock IdP failed: {status} {body}")

    def test_unverified_email_does_not_autolink(self):
        discovery = discover()
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(16)
        params = {
            "client_id": "playos-web",
            "response_type": "code",
            "scope": "openid profile email",
            "redirect_uri": WEB_REDIRECT_URI,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "kc_idp_hint": self.IDP_ALIAS,
        }
        auth_url = discovery["authorization_endpoint"] + "?" + urllib.parse.urlencode(
            params
        )
        final_url, page, _ = browser_login(auth_url, self.SRC_USER, self.SRC_PASS)

        # A successful auto-link would have returned an authorization code.
        query = parse_redirect_params(final_url)
        auto_linked = "code" in query
        self.assertFalse(
            auto_linked,
            "unverified email was auto-linked; trustEmail=false did not prevent it",
        )
        # Explicit linking prompt is expected for a matching unverified email.
        self.assertIn("first-broker-login", final_url)
        lowered = page.lower()
        self.assertIn("already exists", lowered)
        self.assertIn("existing account", lowered)

        # The existing account must not have been federated/linked.
        status, linked = ADMIN.api(
            "GET", f"/users/{self.player_uid}/federated-identity"
        )
        self.assertEqual(status, 200)
        self.assertEqual(linked, [], f"account was linked despite unverified email: {linked}")


@unittest.skipUnless(SECOND_REALM, "SECOND_REALM not set; skipping second-tenant check")
class TenantIsolationTests(unittest.TestCase):
    def test_second_tenant_realm_emits_own_tenant_and_issuer(self):
        realm = SECOND_REALM
        tenant = SECOND_TENANT
        self.assertTrue(tenant, "SECOND_TENANT must be set with SECOND_REALM")
        ADMIN.ensure_user(
            PLAYER_USER, "s27-player@tenant2.example.com", PLAYER_PASS, roles=["player"], realm=realm
        )
        status, tokens = password_grant(PLAYER_USER, PLAYER_PASS, realm=realm)
        self.assertEqual(status, 200, f"tenant token failed: {tokens}")
        claims = decode_jwt(tokens["access_token"])
        self.assertEqual(claims["tenant"], tenant)
        self.assertEqual(claims["iss"], realm_url(realm))
        self.assertNotEqual(realm_url(realm), realm_url(REALM))
        id_claims = decode_jwt(tokens["id_token"])
        self.assertEqual(id_claims["tenant"], tenant)
        self.assertEqual(id_claims["iss"], realm_url(realm))
        self.assertNotEqual(tenant, TENANT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
