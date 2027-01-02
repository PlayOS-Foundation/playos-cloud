#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# User-preserving public-origin realm update (Sprint 103).
# Updates playos-web redirect URIs / web origins and the realm hardening fields
# in the LIVE realm via the Keycloak Admin API without deleting users/sessions.
# Deliberately does NOT patch smtpServer (that would wipe the injected SMTP
# password); run apply-secrets.sh afterwards when SMTP settings changed.
# Set CONFIRM_PUBLIC_UPDATE=1 (after backing up PostgreSQL) or DRY_RUN=1.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

if [ "${DRY_RUN:-0}" != "1" ] && [ "${CONFIRM_PUBLIC_UPDATE:-0}" != "1" ]; then
    echo "error: refusing to update the live realm without CONFIRM_PUBLIC_UPDATE=1" >&2
    echo "       back up PostgreSQL first (see docs/identity-selfhost.md) or run with DRY_RUN=1" >&2
    exit 1
fi

rendered="$(mktemp)"
trap 'rm -f "$rendered"; token=""' EXIT
"$SCRIPT_DIR/render-realm.sh" "$rendered" >/dev/null

realm_patch="$(jq -c '{
    bruteForceProtected, failureFactor, waitIncrementSeconds,
    quickLoginCheckMilliSeconds, maxFailureWaitSeconds, maxDeltaTimeSeconds,
    passwordPolicy, verifyEmail, resetPasswordAllowed, registrationAllowed,
    loginWithEmailAllowed, sslRequired, loginTheme,
    eventsEnabled, eventsListeners, adminEventsEnabled, adminEventsDetailsEnabled
}' "$rendered")"
web_patch="$(jq -c '.clients[] | select(.clientId=="playos-web") | {redirectUris, webOrigins,
    attributes: { "post.logout.redirect.uris": .attributes["post.logout.redirect.uris"] }}' "$rendered")"

echo "public origin: ${PLAYOS_WEB_ORIGIN}"
echo "planned playos-web redirectUris: $(jq -r '.redirectUris | join(", ")' <<<"$web_patch")"
echo "planned playos-web webOrigins:  $(jq -r '.webOrigins | join(", ")' <<<"$web_patch")"
echo "planned playos-web post-logout redirect URIs: $(jq -r '.attributes["post.logout.redirect.uris"]' <<<"$web_patch")"
echo "planned realm hardening fields: $realm_patch"

if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN=1: no changes sent to Keycloak"
    exit 0
fi

token="$(admin_token)"

# ── realm hardening / registration settings ─────────────────────────────
current_realm="$(kc_probe GET "/admin/realms/$REALM_NAME" --fail --max-time 15 \
    -H "Authorization: Bearer $token")"
updated_realm="$(jq --argjson patch "$realm_patch" '. * $patch' <<<"$current_realm")"
status="$(kc_probe PUT "/admin/realms/$REALM_NAME" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    --data-binary @- <<<"$updated_realm")"
if [ "$status" != "204" ]; then
    echo "error: failed to update realm '$REALM_NAME' (HTTP $status)" >&2
    exit 1
fi
echo "realm '$REALM_NAME': hardening fields updated (users preserved)"

# ── playos-web client redirect URIs / web origins ───────────────────────
client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-web" \
    --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
if [ -z "$client_id" ]; then
    echo "error: client 'playos-web' not found in realm '$REALM_NAME'" >&2
    exit 1
fi
current_client="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id" \
    --fail --max-time 15 -H "Authorization: Bearer $token")"
updated_client="$(jq --argjson patch "$web_patch" '. * $patch' <<<"$current_client")"
status="$(kc_probe PUT "/admin/realms/$REALM_NAME/clients/$client_id" \
    -o /dev/null -w '%{http_code}' --max-time 15 \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    --data-binary @- <<<"$updated_client")"
if [ "$status" != "204" ]; then
    echo "error: failed to update playos-web client (HTTP $status)" >&2
    exit 1
fi
echo "client 'playos-web': redirectUris/webOrigins updated (users preserved)"

# ── verify public discovery issuer ──────────────────────────────────────
issuer="$(kc_probe GET "/realms/$REALM_NAME/.well-known/openid-configuration" \
    --fail --max-time 15 | jq -r .issuer)"
expected="${KC_HOSTNAME%/}/realms/$REALM_NAME"
if [ "$issuer" != "$expected" ]; then
    echo "error: discovery issuer '$issuer' does not match expected '$expected'" >&2
    exit 1
fi
echo "issuer verified: $issuer"
echo "public-origin realm update complete"
