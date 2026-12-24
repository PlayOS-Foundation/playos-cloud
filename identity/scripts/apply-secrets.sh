#!/usr/bin/env bash
# Inject social IdP client secrets from the environment into the live realm.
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

apply_provider google "$GOOGLE_CLIENT_ID" "$GOOGLE_CLIENT_SECRET"
apply_provider github "$GITHUB_CLIENT_ID" "$GITHUB_CLIENT_SECRET"
