#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Secret and image-pin hygiene scan for the identity stack.
# Fails if the committed realm template contains secret material, a secret
# file is tracked, or an image uses :latest.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

fail=0
template="$IDENTITY_DIR/realm/playos-realm.json"

if grep -Eq ':[[:space:]]*"?latest"?' "$IDENTITY_DIR/versions.lock" \
    "$IDENTITY_DIR/docker-compose.yml" "$template"; then
    echo "error: ':latest' image tag found" >&2
    fail=1
fi

if git -C "$REPO_DIR" ls-files --error-unmatch identity/.env >/dev/null 2>&1; then
    echo "error: identity/.env is tracked" >&2
    fail=1
fi
if git -C "$REPO_DIR" ls-files identity/realm/rendered identity/realm/export | grep -q .; then
    echo "error: rendered/exported realm files are tracked" >&2
    fail=1
fi

if jq -e '[.. | objects | select(has("clientSecret") or has("privateKey") or has("secret") or has("certificate"))] | length > 0' \
    "$template" >/dev/null; then
    echo "error: realm template contains secret/key material" >&2
    fail=1
fi

if jq -e '[.. | objects | .id?] | map(select(. != null)) | length > 0' \
    "$template" >/dev/null; then
    echo "error: realm template contains generated entity ids" >&2
    fail=1
fi

if grep -RIn --exclude-dir=.git --exclude-dir=rendered --exclude-dir=export \
    --exclude=.env -E 'BEGIN [A-Z ]*PRIVATE KEY' "$IDENTITY_DIR" >/dev/null; then
    echo "error: private key material found in identity/" >&2
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi

echo "secret/pin scan passed: no :latest tags, no tracked secrets, template is clean"
