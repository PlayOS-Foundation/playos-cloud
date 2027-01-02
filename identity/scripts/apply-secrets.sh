#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Inject social IdP and service-account client secrets from the environment
# into the live realm.
# Secrets are never printed or written to the repo.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

token="$(admin_token)"
trap 'token=""' EXIT

apply_provider() {
    local alias="$1" client_id="$2" client_secret="$3"
    local path="/admin/realms/$REALM_NAME/identity-provider/instances/$alias"
    local current
    current="$(kc_probe GET "$path" --fail --max-time 15 -H "Authorization: Bearer $token")"

    local enabled=false
    if [ -n "$client_id" ] && [ -n "$client_secret" ]; then
        enabled=true
    fi

    local updated
    if [ "$enabled" = true ]; then
        updated="$(jq --arg id "$client_id" --arg secret "$client_secret" \
            '.config.clientId = $id | .config.clientSecret = $secret | .enabled = true' <<<"$current")"
    else
        updated="$(jq '.config.clientSecret = "" | .enabled = false' <<<"$current")"
    fi

    local status
    status="$(kc_probe PUT "$path" -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/json' \
        --data-binary @- <<<"$updated")"
    if [ "$status" != "204" ]; then
        echo "error: failed to update identity provider '$alias' (HTTP $status)" >&2
        return 1
    fi
    if [ "$enabled" = true ]; then
        echo "identity provider '$alias': enabled (credentials injected)"
    else
        echo "identity provider '$alias': disabled (credentials not configured)"
    fi
}

apply_accountd() {
    local secret="${ACCOUNTD_CLIENT_SECRET:-}"
    if [ -z "$secret" ]; then
        echo "service account 'playos-accountd': secret not configured (registration disabled)"
        return 0
    fi
    local client_id
    client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-accountd" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    if [ -z "$client_id" ]; then
        echo "error: client 'playos-accountd' not found in realm '$REALM_NAME'" >&2
        return 1
    fi
    local current updated status
    current="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id" \
        --fail --max-time 15 -H "Authorization: Bearer $token")"
    updated="$(jq --arg secret "$secret" '.secret = $secret' <<<"$current")"
    status="$(kc_probe PUT "/admin/realms/$REALM_NAME/clients/$client_id" \
        -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data-binary @- <<<"$updated")"
    if [ "$status" != "204" ]; then
        echo "error: failed to set playos-accountd client secret (HTTP $status)" >&2
        return 1
    fi

    # Keycloak 26.8 requires the kc-admin-api client scope (admin-audience
    # mapper) on service-account clients that call the Admin REST API.
    local admin_scope_id client_scopes
    admin_scope_id="$(kc_probe GET "/admin/realms/$REALM_NAME/client-scopes" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[] | select(.name=="kc-admin-api") | .id' | head -1)"
    if [ -z "$admin_scope_id" ]; then
        echo "error: kc-admin-api client scope not found in realm '$REALM_NAME'" >&2
        return 1
    fi
    client_scopes="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id/default-client-scopes" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[].name')"
    if ! grep -qx 'kc-admin-api' <<<"$client_scopes"; then
        status="$(kc_probe PUT "/admin/realms/$REALM_NAME/clients/$client_id/default-client-scopes/$admin_scope_id" \
            -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $token")"
        if [ "$status" != "204" ] && [ "$status" != "200" ]; then
            echo "error: failed to add kc-admin-api scope to playos-accountd (HTTP $status)" >&2
            return 1
        fi
        echo "service account 'playos-accountd': kc-admin-api default client scope added"
    fi

    # Least-privilege service account: manage-users + view-users + view-realm
    # (view-realm lets it resolve the publisher realm role for Sprint 126 grants).
    local sa_user rm_client rm_id roles status_roles
    sa_user="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id/service-account-user" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.id // empty')"
    if [ -z "$sa_user" ]; then
        sa_user="$(kc_probe GET "/admin/realms/$REALM_NAME/users?username=service-account-playos-accountd&exact=true" \
            --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    fi
    if [ -z "$sa_user" ]; then
        echo "error: playos-accountd service-account user not found" >&2
        return 1
    fi
    rm_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=realm-management" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    if [ -z "$rm_id" ]; then
        echo "error: realm-management client not found" >&2
        return 1
    fi
    roles="["
    local role rep sep=""
    for role in manage-users view-users view-realm; do
        rep="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$rm_id/roles/$role" \
            --fail --max-time 15 -H "Authorization: Bearer $token")"
        roles="${roles}${sep}${rep}"
        sep=","
    done
    roles="${roles}]"
    status_roles="$(kc_probe POST "/admin/realms/$REALM_NAME/users/$sa_user/role-mappings/clients/$rm_id" \
        -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data-binary @- <<<"$roles")"
    if [ "$status_roles" != "204" ] && [ "$status_roles" != "200" ]; then
        echo "error: failed to map playos-accountd roles (HTTP $status_roles)" >&2
        return 1
    fi
    echo "service account 'playos-accountd': secret injected, roles manage-users + view-users + view-realm"
}

apply_publisher() {
    local secret="${PUBLISHER_CLIENT_SECRET:-}"
    if [ -z "$secret" ]; then
        echo "service account 'playos-publisher': secret not configured (marketplace publishing disabled)"
        return 0
    fi
    local client_id
    client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-publisher" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    if [ -z "$client_id" ]; then
        local rendered repr status
        rendered="$(mktemp)"
        "$SCRIPT_DIR/render-realm.sh" "$rendered" >/dev/null
        repr="$(jq -c --arg secret "$secret" '.clients[] | select(.clientId=="playos-publisher") | . + {secret: $secret}' "$rendered")"
        rm -f "$rendered"
        if [ -z "$repr" ] || [ "$repr" = "null" ]; then
            echo "error: playos-publisher client missing from rendered realm template" >&2
            return 1
        fi
        status="$(kc_probe POST "/admin/realms/$REALM_NAME/clients" -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
            --data-binary @- <<<"$repr")"
        if [ "$status" != "201" ] && [ "$status" != "204" ]; then
            echo "error: failed to create playos-publisher client (HTTP $status)" >&2
            return 1
        fi
        echo "client 'playos-publisher': created from template"
        client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-publisher" \
            --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    fi
    if [ -z "$client_id" ]; then
        echo "error: client 'playos-publisher' not found in realm '$REALM_NAME'" >&2
        return 1
    fi
    local current updated status
    current="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id" \
        --fail --max-time 15 -H "Authorization: Bearer $token")"
    updated="$(jq --arg secret "$secret" '.secret = $secret' <<<"$current")"
    status="$(kc_probe PUT "/admin/realms/$REALM_NAME/clients/$client_id" \
        -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data-binary @- <<<"$updated")"
    if [ "$status" != "204" ]; then
        echo "error: failed to set playos-publisher client secret (HTTP $status)" >&2
        return 1
    fi

    # Least-privilege service account: realm role 'publisher' only.
    local sa_user role status_role
    sa_user="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id/service-account-user" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.id // empty')"
    if [ -z "$sa_user" ]; then
        sa_user="$(kc_probe GET "/admin/realms/$REALM_NAME/users?username=service-account-playos-publisher&exact=true" \
            --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    fi
    if [ -z "$sa_user" ]; then
        echo "error: playos-publisher service-account user not found" >&2
        return 1
    fi
    role="$(kc_probe GET "/admin/realms/$REALM_NAME/roles/publisher" \
        --fail --max-time 15 -H "Authorization: Bearer $token")"
    status_role="$(kc_probe POST "/admin/realms/$REALM_NAME/users/$sa_user/role-mappings/realm" \
        -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data-binary "[$role]")"
    if [ "$status_role" != "204" ] && [ "$status_role" != "200" ]; then
        echo "error: failed to map playos-publisher realm role (HTTP $status_role)" >&2
        return 1
    fi
    echo "service account 'playos-publisher': secret injected, realm role publisher mapped"
}

apply_smtp() {
    local configured=false
    if [ -n "$SMTP_HOST" ] && [ -n "$SMTP_FROM" ]; then
        configured=true
    fi
    local current updated status
    current="$(kc_probe GET "/admin/realms/$REALM_NAME" --fail --max-time 15 \
        -H "Authorization: Bearer $token")"
    if [ "$configured" = true ]; then
        if [ "$SMTP_AUTH" = "true" ] && [ -z "$SMTP_PASSWORD" ]; then
            echo "error: SMTP_HOST/SMTP_FROM set with SMTP_AUTH=true but SMTP_PASSWORD is empty" >&2
            return 1
        fi
        updated="$(jq --arg host "$SMTP_HOST" --arg port "$SMTP_PORT" \
            --arg from "$SMTP_FROM" --arg from_name "$SMTP_FROM_DISPLAY_NAME" \
            --arg user "$SMTP_USER" --arg password "$SMTP_PASSWORD" \
            --arg starttls "$SMTP_STARTTLS" --arg ssl "$SMTP_SSL" --arg auth "$SMTP_AUTH" \
            '.verifyEmail = true
             | .resetPasswordAllowed = true
             | .smtpServer = {
                 host: $host, port: $port, from: $from, fromDisplayName: $from_name,
                 ssl: $ssl, starttls: $starttls, auth: $auth, user: $user,
                 allowutf8: "true"
               }
             | if $auth == "true" then .smtpServer.password = $password else . end' <<<"$current")"
        status="$(kc_probe PUT "/admin/realms/$REALM_NAME" -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
            --data-binary @- <<<"$updated")"
        if [ "$status" != "204" ]; then
            echo "error: failed to configure SMTP on realm '$REALM_NAME' (HTTP $status)" >&2
            return 1
        fi
        echo "smtp: configured host=$SMTP_HOST port=$SMTP_PORT from=$SMTP_FROM verifyEmail=true resetPasswordAllowed=true"
    else
        updated="$(jq '.verifyEmail = false | .resetPasswordAllowed = false | .smtpServer = {}' <<<"$current")"
        status="$(kc_probe PUT "/admin/realms/$REALM_NAME" -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
            --data-binary @- <<<"$updated")"
        if [ "$status" != "204" ]; then
            echo "error: failed to clear SMTP settings on realm '$REALM_NAME' (HTTP $status)" >&2
            return 1
        fi
        echo "smtp: not configured (verifyEmail=false resetPasswordAllowed=false)"
    fi
}

apply_cli() {
    local client_id status
    client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-cli" \
        --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    if [ -z "$client_id" ]; then
        local rendered repr
        rendered="$(mktemp)"
        "$SCRIPT_DIR/render-realm.sh" "$rendered" >/dev/null
        repr="$(jq -c '.clients[] | select(.clientId=="playos-cli")' "$rendered")"
        rm -f "$rendered"
        if [ -z "$repr" ] || [ "$repr" = "null" ]; then
            echo "error: playos-cli client missing from rendered realm template" >&2
            return 1
        fi
        status="$(kc_probe POST "/admin/realms/$REALM_NAME/clients" -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
            --data-binary @- <<<"$repr")"
        if [ "$status" != "201" ] && [ "$status" != "204" ]; then
            echo "error: failed to create playos-cli client (HTTP $status)" >&2
            return 1
        fi
        echo "client 'playos-cli': created from template (public device grant)"
        client_id="$(kc_probe GET "/admin/realms/$REALM_NAME/clients?clientId=playos-cli" \
            --fail --max-time 15 -H "Authorization: Bearer $token" | jq -r '.[0].id // empty')"
    else
        echo "client 'playos-cli': present"
    fi
    if [ -z "$client_id" ]; then
        echo "error: client 'playos-cli' not found in realm '$REALM_NAME'" >&2
        return 1
    fi
    # Keycloak defaults an empty redirectUris/webOrigins list to ["/*"] when a
    # client is created over the Admin REST API; clear it to match the template.
    local current updated
    current="$(kc_probe GET "/admin/realms/$REALM_NAME/clients/$client_id" \
        --fail --max-time 15 -H "Authorization: Bearer $token")"
    if jq -e '((.redirectUris // []) == [] and (.webOrigins // []) == [])' >/dev/null <<<"$current"; then
        return 0
    fi
    updated="$(jq '.redirectUris = [] | .webOrigins = []' <<<"$current")"
    status="$(kc_probe PUT "/admin/realms/$REALM_NAME/clients/$client_id" -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data-binary @- <<<"$updated")"
    if [ "$status" != "204" ]; then
        echo "error: failed to clear playos-cli redirect/web origins (HTTP $status)" >&2
        return 1
    fi
    echo "client 'playos-cli': cleared default redirectUris/webOrigins"
}

apply_provider google "$GOOGLE_CLIENT_ID" "$GOOGLE_CLIENT_SECRET"
apply_provider github "$GITHUB_CLIENT_ID" "$GITHUB_CLIENT_SECRET"
apply_accountd
apply_publisher
apply_cli
apply_smtp
