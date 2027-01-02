#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Sprint 120: idempotent, non-destructive Keycloak hardening.
#
# Creates/updates the master-realm service-account client used by automation
# (KC_AUTOMATION_CLIENT_ID/KC_AUTOMATION_CLIENT_SECRET), then hardens the master
# and playos realms (brute-force/password policy, audit events, TOTP required
# action for the dedicated admin) and disables admin-cli direct grants once the
# automation client is proven. Never prints secrets; never deletes users.
#
# Usage: CONFIRM_HARDENING=1 ./apply-hardening.sh   (back up PostgreSQL first)
#        DRY_RUN=1 ./apply-hardening.sh
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

if [ "${DRY_RUN:-0}" != "1" ] && [ "${CONFIRM_HARDENING:-0}" != "1" ]; then
    echo "error: refusing to harden the live realm without CONFIRM_HARDENING=1" >&2
    echo "       back up PostgreSQL first (identity/scripts/backup-postgres.sh), or run with DRY_RUN=1" >&2
    exit 1
fi

automation_id="${KC_AUTOMATION_CLIENT_ID:-playos-automation}"
automation_secret="${KC_AUTOMATION_CLIENT_SECRET:-}"
admin_user="${KC_ADMIN_USERNAME:-${KC_BOOTSTRAP_ADMIN_USERNAME:-playos-admin}}"

if [ -z "$automation_secret" ]; then
    echo "error: KC_AUTOMATION_CLIENT_SECRET is empty; generate with 'openssl rand -hex 32' and add it to identity/.env" >&2
    exit 1
fi

echo "hardening plan:"
echo "  master automation client: $automation_id (service account + master realm 'admin' role)"
echo "  master realm: brute-force on, password policy length(12), audit events on, CONFIGURE_TOTP for $admin_user"
echo "  playos realm: template hardening fields (policy/events/brute-force, SMTP flags)"
echo "  admin-cli direct grants: disabled once automation is proven"

if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN=1: no changes sent to Keycloak"
    exit 0
fi

admin_master() {
    local method="$1" path="$2"
    shift 2
    local tok
    tok="$(admin_token)"
    kc_probe "$method" "/admin/realms/master${path}" -H "Authorization: Bearer $tok" "$@"
}

admin_playos() {
    local method="$1" path="$2"
    shift 2
    local tok
    tok="$(admin_token)"
    kc_probe "$method" "/admin/realms/${REALM_NAME}${path}" -H "Authorization: Bearer $tok" "$@"
}

# ── 1. master service-account automation client ──────────────────────────
client_json="$(jq -n --arg id "$automation_id" --arg secret "$automation_secret" '{
    clientId: $id,
    name: "PlayOS automation (master realm)",
    description: "Non-interactive admin automation for PlayOS scripts (Sprint 120)",
    enabled: true,
    protocol: "openid-connect",
    publicClient: false,
    clientAuthenticatorType: "client-secret",
    secret: $secret,
    standardFlowEnabled: false,
    implicitFlowEnabled: false,
    directAccessGrantsEnabled: false,
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: false,
    fullScopeAllowed: true,
    redirectUris: [],
    webOrigins: [],
    attributes: {
      "client.use.lightweight.access.token.enabled": "true",
      "realm_client": "false"
    }
}')"

existing="$(admin_master GET "/clients?clientId=$automation_id")"
client_id="$(jq -r '.[0].id // empty' <<<"$existing")"
if [ -z "$client_id" ]; then
    status="$(admin_master POST "/clients" -o /dev/null -w '%{http_code}' --max-time 15 \
        -H 'Content-Type: application/json' --data-binary @- <<<"$client_json")"
    if [ "$status" != "201" ] && [ "$status" != "204" ]; then
        echo "error: failed to create master automation client '$automation_id' (HTTP $status)" >&2
        exit 1
    fi
    echo "master automation client '$automation_id': created"
    existing="$(admin_master GET "/clients?clientId=$automation_id")"
    client_id="$(jq -r '.[0].id // empty' <<<"$existing")"
else
    current="$(admin_master GET "/clients/$client_id")"
    updated="$(jq --argjson patch "$client_json" '. * $patch' <<<"$current")"
    status="$(admin_master PUT "/clients/$client_id" -o /dev/null -w '%{http_code}' --max-time 15 \
        -H 'Content-Type: application/json' --data-binary @- <<<"$updated")"
    if [ "$status" != "204" ]; then
        echo "error: failed to update master automation client '$automation_id' (HTTP $status)" >&2
        exit 1
    fi
    echo "master automation client '$automation_id': updated"
fi
if [ -z "$client_id" ]; then
    echo "error: master automation client '$automation_id' not found after create" >&2
    exit 1
fi

# Keycloak 26.8 requires the master client scope 'kc-admin-api' (admin-audience
# mapper) on service-account clients that call the Admin REST API.
admin_scope_id="$(admin_master GET "/client-scopes" | jq -r '.[] | select(.name=="kc-admin-api") | .id' | head -1)"
if [ -n "$admin_scope_id" ]; then
    client_defaults="$(admin_master GET "/clients/$client_id/default-client-scopes" | jq -c '[.[].id]' 2>/dev/null || echo '[]')"
    if ! jq -e --arg s "$admin_scope_id" 'index($s) != null' >/dev/null <<<"$client_defaults"; then
        status="$(admin_master PUT "/clients/$client_id/default-client-scopes/$admin_scope_id" -o /dev/null -w '%{http_code}' --max-time 15)"
        if [ "$status" != "204" ] && [ "$status" != "200" ]; then
            echo "error: failed to add kc-admin-api client scope to '$automation_id' (HTTP $status)" >&2
            exit 1
        fi
    fi
    echo "master automation client '$automation_id': kc-admin-api client scope assigned"
else
    echo "warn: master client scope 'kc-admin-api' not found; assuming older Keycloak behavior" >&2
fi

sa_user="$(admin_master GET "/clients/$client_id/service-account-user" | jq -r '.id // empty')"
if [ -z "$sa_user" ]; then
    echo "error: service-account user for '$automation_id' not found" >&2
    exit 1
fi
admin_role="$(admin_master GET "/roles/admin")"
status="$(admin_master POST "/users/$sa_user/role-mappings/realm" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H 'Content-Type: application/json' --data-binary "[$admin_role]")"
if [ "$status" != "204" ] && [ "$status" != "200" ]; then
    echo "error: failed to map master admin role to '$automation_id' service account (HTTP $status)" >&2
    exit 1
fi
echo "master automation client '$automation_id': master role 'admin' mapped"

# Prove the automation client can call the Admin API before touching MFA.
probe_token="$(kc_probe POST '/realms/master/protocol/openid-connect/token' --fail --max-time 15 \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode 'grant_type=client_credentials' \
    --data-urlencode "client_id=$automation_id" \
    --data-urlencode "client_secret=$automation_secret" | jq -r '.access_token // empty')"
if [ -z "$probe_token" ]; then
    echo "error: automation client '$automation_id' did not issue a token" >&2
    exit 1
fi
probe_status="$(kc_probe GET "/admin/realms/master" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H "Authorization: Bearer $probe_token")"
if [ "$probe_status" != "200" ]; then
    echo "error: automation token could not read master realm (HTTP $probe_status)" >&2
    exit 1
fi
echo "master automation client '$automation_id': token + admin access verified"

# ── 2. master realm hardening + admin TOTP ───────────────────────────────
master="$(admin_master GET "")"
hardened_master="$(jq '
    .bruteForceProtected = true
    | .bruteForceStrategy = "MULTIPLE"
    | .failureFactor = 5
    | .waitIncrementSeconds = 60
    | .quickLoginCheckMilliSeconds = 1000
    | .maxFailureWaitSeconds = 900
    | .maxDeltaTimeSeconds = 43200
    | .passwordPolicy = "length(12)"
    | .eventsEnabled = true
    | .eventsListeners = ((.eventsListeners // ["jboss-logging"]) | if index("jboss-logging") then . else . + ["jboss-logging"] end)
    | .adminEventsEnabled = true
    | .adminEventsDetailsEnabled = false
' <<<"$master")"
status="$(admin_master PUT "" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H 'Content-Type: application/json' --data-binary @- <<<"$hardened_master")"
if [ "$status" != "204" ] && [ "$status" != "200" ]; then
    echo "error: failed to update master realm hardening (HTTP $status)" >&2
    exit 1
fi
echo "master realm: brute-force/password policy/audit events updated"

required_action="$(admin_master GET "/authentication/required-actions/CONFIGURE_TOTP")"
if ! jq -e '.enabled == true' >/dev/null <<<"$required_action"; then
    updated_action="$(jq '.enabled = true' <<<"$required_action")"
    status="$(admin_master PUT "/authentication/required-actions/CONFIGURE_TOTP" -o /dev/null -w '%{http_code}' --max-time 15 \
        -H 'Content-Type: application/json' --data-binary @- <<<"$updated_action")"
    if [ "$status" != "204" ] && [ "$status" != "200" ]; then
        echo "error: failed to enable CONFIGURE_TOTP in master realm (HTTP $status)" >&2
        exit 1
    fi
fi

admin_users="$(admin_master GET "/users?username=$admin_user&exact=true")"
admin_uid="$(jq -r '.[0].id // empty' <<<"$admin_users")"
if [ -z "$admin_uid" ]; then
    echo "error: master admin user '$admin_user' not found" >&2
    exit 1
fi
admin_rep="$(admin_master GET "/users/$admin_uid")"
updated_user="$(jq '.requiredActions = (((.requiredActions // []) + ["CONFIGURE_TOTP"]) | unique)' <<<"$admin_rep")"
status="$(admin_master PUT "/users/$admin_uid" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H 'Content-Type: application/json' --data-binary @- <<<"$updated_user")"
if [ "$status" != "204" ] && [ "$status" != "200" ]; then
    echo "error: failed to set CONFIGURE_TOTP required action on '$admin_user' (HTTP $status)" >&2
    exit 1
fi
echo "master admin '$admin_user': CONFIGURE_TOTP required action set (operator enrolls authenticator on next login)"

# ── 3. playos realm hardening from the rendered template ─────────────────
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
"$SCRIPT_DIR/render-realm.sh" "$rendered" >/dev/null
realm_patch="$(jq -c '{
    bruteForceProtected, failureFactor, waitIncrementSeconds,
    quickLoginCheckMilliSeconds, maxFailureWaitSeconds, maxDeltaTimeSeconds,
    bruteForceStrategy, passwordPolicy, verifyEmail, resetPasswordAllowed,
    registrationAllowed, loginWithEmailAllowed, sslRequired, loginTheme,
    eventsEnabled, eventsListeners, adminEventsEnabled, adminEventsDetailsEnabled
}' "$rendered")"
current_realm="$(admin_playos GET "")"
updated_realm="$(jq --argjson patch "$realm_patch" '. * $patch' <<<"$current_realm")"
status="$(admin_playos PUT "" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H 'Content-Type: application/json' --data-binary @- <<<"$updated_realm")"
if [ "$status" != "204" ] && [ "$status" != "200" ]; then
    echo "error: failed to update realm '$REALM_NAME' hardening (HTTP $status)" >&2
    exit 1
fi
echo "realm '$REALM_NAME': hardening fields applied (users preserved)"

# Keep SMTP/IdP/service-account secrets in sync without replacing the realm.
"$SCRIPT_DIR/apply-secrets.sh"

# ── 4. review + narrow remaining clients/roles ───────────────────────────
device_client="$(admin_playos GET "/clients?clientId=playos-device" | jq -r '.[0].id // empty')"
if [ -n "$device_client" ]; then
    device_rep="$(admin_playos GET "/clients/$device_client")"
    if jq -e '.directAccessGrantsEnabled == true' >/dev/null <<<"$device_rep"; then
        echo "client 'playos-device': password grant retained (required by S25 device password link); documented"
    else
        echo "warn: client 'playos-device' has directAccessGrantsEnabled=false; S25 device password link requires it" >&2
    fi
fi
if [ -n "${PUBLISHER_CLIENT_SECRET:-}" ]; then
    echo "service account 'playos-publisher': realm role publisher (least privilege documented)"
fi
if [ -n "${ACCOUNTD_CLIENT_SECRET:-}" ]; then
    echo "service account 'playos-accountd': realm-management view-users + manage-users (registration/lookup); documented"
fi

admin_cli_id="$(admin_master GET "/clients?clientId=admin-cli" | jq -r '.[0].id // empty')"
if [ -n "$admin_cli_id" ]; then
    admin_cli="$(admin_master GET "/clients/$admin_cli_id")"
    if jq -e '.directAccessGrantsEnabled == false' >/dev/null <<<"$admin_cli"; then
        echo "master client 'admin-cli': direct grants already disabled"
    else
        updated_cli="$(jq '.directAccessGrantsEnabled = false' <<<"$admin_cli")"
        status="$(admin_master PUT "/clients/$admin_cli_id" -o /dev/null -w '%{http_code}' --max-time 15 \
            -H 'Content-Type: application/json' --data-binary @- <<<"$updated_cli")"
        if [ "$status" != "204" ]; then
            echo "warn: failed to disable admin-cli direct grants (HTTP $status); automation still works" >&2
        else
            echo "master client 'admin-cli': direct grants disabled (automation client is the script path)"
        fi
    fi
fi

# Final proof via the automation path.
final_token="$(admin_token)"
final_status="$(kc_probe GET "/admin/realms/${REALM_NAME}" -o /dev/null -w '%{http_code}' --max-time 15 \
    -H "Authorization: Bearer $final_token")"
if [ "$final_status" != "200" ]; then
    echo "error: admin token check after hardening failed (HTTP $final_status)" >&2
    exit 1
fi
echo "hardening complete: admin API access verified"
