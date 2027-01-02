#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Sprint 120: read-only security audit for the public PlayOSUniverse deployment.
#
#   security-audit.sh --static   repo-only checks (safe in CI, no secrets/VPS)
#   security-audit.sh            full VPS audit (host, SSH, firewall, Docker,
#                                Keycloak realms, Caddy headers/TLS, backups)
#
# Prints pass/fail/warn lines; never prints secret values. Exits non-zero on any
# failure (warnings do not fail, e.g. operator-gated SMTP/offsite/TOTP steps).
set -uo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

STATIC_MODE=0
if [ "${1:-}" = "--static" ]; then
    STATIC_MODE=1
elif [ -n "${1:-}" ]; then
    echo "usage: security-audit.sh [--static]" >&2
    exit 2
fi

fail=0
warn=0
ok()   { printf 'ok   %s\n' "$*"; }
bad()  { printf 'FAIL %s\n' "$*" >&2; fail=$((fail + 1)); }
warn() { printf 'warn %s\n' "$*"; warn=$((warn + 1)); }

check_file() {
    local path="$1" label="$2"
    if [ -s "$path" ]; then ok "$label"; else bad "$label missing: $path"; fi
}

if [ "$STATIC_MODE" = "1" ]; then
    echo "== security audit: static =="
    pins="$IDENTITY_DIR/versions.lock"
    compose_file="$IDENTITY_DIR/docker-compose.yml"
    caddy="$IDENTITY_DIR/proxy/Caddyfile"
    realm="$IDENTITY_DIR/realm/playos-realm.json"

    grep -qE '^KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:[0-9]+\.[0-9]+\.[0-9]+$' "$pins" \
        && ok "Keycloak exact pin" || bad "Keycloak pin not exact"
    grep -qE '^CADDY_IMAGE=caddy:[0-9]+\.[0-9]+\.[0-9]+-alpine$' "$pins" \
        && ok "Caddy exact pin" || bad "Caddy pin not exact alpine version"
    grep -qE '^POSTGRES_IMAGE=postgres:[0-9]+\.[0-9]+-alpine[0-9]' "$pins" \
        && ok "Postgres exact pin" || bad "Postgres pin floating"
    if grep -Eq ':[[:space:]]*"?latest"?' "$pins" "$compose_file"; then
        bad ":latest image tag present"
    else
        ok "no :latest image tags"
    fi

    # Compose hardening: 10 services (9 always-on + keycloak-tools) all inherit the anchor.
    svc_count=$(grep -c '<<: \*default-hardening' "$compose_file" || true)
    [ "$svc_count" -ge 10 ] && ok "Compose hardening anchor on all services ($svc_count)" \
        || bad "Compose hardening anchor missing on some services ($svc_count/10)"
    grep -q '^  marketplaced:' "$compose_file" && grep -q 'PLAYOS_MARKETPLACE_DB_PASSWORD' "$compose_file" \
        && grep -q 'MARKETPLACE_DOMAIN' "$compose_file" \
        && ok "Compose has the marketplace service/DB env/domain wiring" \
        || bad "Compose missing marketplaced service/DB env/domain wiring"
    grep -q 'PLAYOS_WEB_ALLOWED_NEXT_ORIGINS' "$compose_file" && grep -q 'PLAYOS_WEB_CORS_ORIGINS' "$compose_file" \
        && ok "Compose has S133 BFF next-origin/CORS env wiring" \
        || bad "Compose missing S133 BFF next-origin/CORS env wiring"
    grep -q 'playos-cli' "$compose_file" && grep -q 'PLAYOS_WEB_ACCOUNTD_URL' "$compose_file" \
        && ok "Compose has S126 playos-cli client / publisher proxy env wiring" \
        || bad "Compose missing S126 playos-cli client / publisher proxy env wiring"
    for needle in 'no-new-privileges:true' 'cap_drop' 'read_only: true' 'mem_limit' 'pids_limit' 'x-logging:'; do
        grep -qF -- "$needle" "$compose_file" && ok "Compose contains $needle" || bad "Compose missing $needle"
    done
    for df in Dockerfile Dockerfile.web Dockerfile.leaderboardd Dockerfile.achievementd Dockerfile.savesd; do
        grep -q '^USER 65532:65532$' "$REPO_DIR/$df" && ok "$df non-root USER" || bad "$df missing non-root USER"
    done
    if [ -f "$REPO_DIR/../playos-marketplace/Dockerfile" ]; then
        grep -q '^USER 65532:65532$' "$REPO_DIR/../playos-marketplace/Dockerfile" \
            && ok "playos-marketplace Dockerfile non-root USER" || bad "playos-marketplace Dockerfile missing non-root USER"
    fi

    grep -q '^(playos_security_headers)' "$caddy" && grep -q 'import playos_security_headers' "$caddy" \
        && ok "Caddy security headers snippet imported" || bad "Caddy security headers snippet missing/imported"
    if grep -qF '{$MARKETPLACE_DOMAIN:store.playos.dev}' "$caddy" \
        && [ "$(grep -c 'import playos_security_headers' "$caddy")" -ge 2 ]; then
        ok "store site block imports the security headers snippet"
    else
        bad "store site block missing or not importing playos_security_headers"
    fi
    if grep -qF 'handle /assets/*' "$caddy" && grep -qF 'handle /app/*' "$caddy" \
        && grep -qF 'handle /app.html' "$caddy" && grep -qF 'handle /index.html' "$caddy" \
        && grep -qF 'handle / {' "$caddy"; then
        ok "store site block routes the S133 player portal to marketplaced"
    else
        bad "store site block missing the S133 portal route handles"
    fi
    for needle in 'Strict-Transport-Security' 'X-Content-Type-Options' 'X-Frame-Options' 'Referrer-Policy' 'Permissions-Policy' '-Server'; do
        grep -qF -- "$needle" "$caddy" && ok "Caddy header $needle" || bad "Caddy header missing $needle"
    done
    grep -qE '@private_admin path .*/admin' "$caddy" && grep -q '/realms/master' "$caddy" \
        && ok "Caddy admin/master blocks present" || bad "Caddy admin/master blocks missing"

    jq -e '.passwordPolicy == "length(12)" and .bruteForceProtected == true' "$realm" >/dev/null \
        && ok "playos realm template policy/brute-force" || bad "playos realm template policy/brute-force"
    jq -e '.eventsEnabled == true and .adminEventsEnabled == true and .adminEventsDetailsEnabled == false' "$realm" >/dev/null \
        && ok "playos realm template audit events" || bad "playos realm template audit events"
    if jq -e '.. | objects | select(has("password")) | .password? // empty' "$realm" 2>/dev/null | grep -q .; then
        bad "realm template contains a password field"
    else
        ok "realm template has no SMTP password"
    fi

    check_file "$IDENTITY_DIR/scripts/apply-hardening.sh" "apply-hardening.sh present"
    check_file "$IDENTITY_DIR/scripts/restore-drill.sh" "restore-drill.sh present"
    check_file "$IDENTITY_DIR/scripts/security-audit.sh" "security-audit.sh present"
    check_file "$IDENTITY_DIR/scripts/marketplace-smoke.sh" "marketplace-smoke.sh present"
    check_file "$IDENTITY_DIR/scripts/lib.sh" "lib.sh present"
    check_file "$REPO_DIR/docs/security-hardening.md" "security-hardening.md present"
    grep -q 'write_files:' "$IDENTITY_DIR/deploy/hetzner-cloud-init.yaml" \
        && grep -q 'restic' "$IDENTITY_DIR/deploy/hetzner-cloud-init.yaml" \
        && ok "cloud-init persists SSH hardening + restic" || bad "cloud-init missing SSH write_files/restic"
    for key in KC_AUTOMATION_CLIENT_ID SMTP_HOST PLAYOS_BACKUP_OFFSITE_REPOSITORY PLAYOS_WEB_ALLOWED_NEXT_ORIGINS PLAYOS_WEB_CORS_ORIGINS; do
        grep -q "^${key}=" "$IDENTITY_DIR/.env.example" && ok ".env.example has $key" || bad ".env.example missing $key"
    done
    if bash -n "$IDENTITY_DIR"/scripts/*.sh 2>/dev/null; then
        ok "all identity scripts pass bash -n"
    else
        bad "identity scripts have bash syntax errors"
    fi
    echo
    echo "static audit: $fail failure(s), $warn warning(s)"
    [ "$fail" -eq 0 ] || exit 1
    exit 0
fi

# ── full VPS audit ────────────────────────────────────────────────────────
ORIGIN="${AUDIT_ORIGIN:-${KC_HOSTNAME:-https://${PROXY_DOMAIN:-auth.playos.dev}}}"
ORIGIN="${ORIGIN%/}"
BACKUP_DIR="${PLAYOS_BACKUP_DIR:-/var/backups/playos-identity}"
echo "== security audit: $ORIGIN =="

# Host / updates / reboot.
if [ -f /var/run/reboot-required ]; then
    bad "reboot required (/var/run/reboot-required present)"
else
    ok "host: no reboot required"
fi
if command -v apt >/dev/null 2>&1; then
    upgradable="$(apt list --upgradable 2>/dev/null | grep -c 'upgradable' || true)"
    [ "${upgradable:-0}" -eq 0 ] && ok "host: apt reports no upgradable packages" \
        || warn "host: $upgradable package(s) listed upgradable (run apt-get update && upgrade)"
fi
ok "host: kernel $(uname -r), $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"

# SSH effective config.
if command -v sshd >/dev/null 2>&1; then
    sshd_eff="$(sshd -T 2>/dev/null || true)"
    check_sshd() {
        local key="$1" want="$2"
        local val
        val="$(awk -v k="$key" '$1==k {print $2}' <<<"$sshd_eff" | head -1)"
        if [ "$val" = "$want" ]; then ok "sshd: $key=$want"; else bad "sshd: $key='$val' (want $want)"; fi
    }
    check_sshd passwordauthentication no
    check_sshd permitrootlogin prohibit-password
    check_sshd kbdinteractiveauthentication no
    check_sshd x11forwarding no
    check_sshd allowagentforwarding no
    check_sshd permitemptypasswords no
    check_sshd gatewayports no
    check_sshd permittunnel no
    case "$(awk '$1=="allowtcpforwarding" {print $2}' <<<"$sshd_eff" | head -1)" in
        local|no) ok "sshd: allowtcpforwarding local/no" ;;
        *) bad "sshd: allowtcpforwarding should be local (got '$(awk '$1=="allowtcpforwarding" {print $2}' <<<"$sshd_eff" | head -1)')" ;;
    esac
    for pair in maxauthtries:3 logingracetime:30 clientaliveinterval:300 clientalivecountmax:2; do
        k="${pair%%:*}"; want="${pair##*:}"
        val="$(awk -v k="$k" '$1==k {print $2}' <<<"$sshd_eff" | head -1)"
        if [ "$val" = "$want" ]; then ok "sshd: $k=$val"; else warn "sshd: $k='$val' (expected $want)"; fi
    done
else
    warn "sshd command not found; SSH effective config not checked"
fi

# Firewall + ports.
if command -v ufw >/dev/null 2>&1; then
    ufw_out="$(ufw status 2>/dev/null || true)"
    if grep -q '^Status: active' <<<"$ufw_out"; then
        ok "ufw active"
        for rule in '22' '80/tcp' '443/tcp' '443/udp'; do
            if [ "$rule" = "22" ]; then
                if grep -Eq 'OpenSSH|(^|[[:space:]])22(/tcp)?([[:space:]]|$)' <<<"$ufw_out"; then
                    ok "ufw allows 22"
                else
                    bad "ufw missing rule for 22"
                fi
            else
                grep -qF "$rule" <<<"$ufw_out" && ok "ufw allows $rule" || bad "ufw missing rule for $rule"
            fi
        done
    else
        bad "ufw is not active"
    fi
fi
if command -v ss >/dev/null 2>&1; then
    listeners="$(ss -Hltn 2>/dev/null | awk '{print $4}' | sort -u)"
    unexpected=false
    while IFS= read -r addr; do
        [ -n "$addr" ] || continue
        port="${addr##*:}"
        case "$addr" in
            127.*|\[::1\]:*) continue ;;
        esac
        case "$port" in
            22|80|443) : ;;
            *) unexpected=true; bad "unexpected public listener: $addr" ;;
        esac
    done <<<"$listeners"
    [ "$unexpected" = false ] && ok "no unexpected public TCP listeners (22/80/443 only)"
fi

# Images vs pins.
pins="$IDENTITY_DIR/versions.lock"
pin_keycloak="$(grep -m1 '^KEYCLOAK_IMAGE=' "$pins" | cut -d= -f2)"
pin_postgres="$(grep -m1 '^POSTGRES_IMAGE=' "$pins" | cut -d= -f2)"
pin_caddy="$(grep -m1 '^CADDY_IMAGE=' "$pins" | cut -d= -f2)"
if command -v docker >/dev/null 2>&1; then
    running_images="$(docker ps --format '{{.Names}}|{{.Image}}' 2>/dev/null || true)"
    if grep -q "|${pin_keycloak}\$" <<<"$running_images"; then ok "running Keycloak matches pin ($pin_keycloak)"; else bad "running Keycloak does not match pin $pin_keycloak"; fi
    if grep -q "|${pin_postgres}\$" <<<"$running_images"; then ok "running Postgres matches pin ($pin_postgres)"; else bad "running Postgres does not match pin $pin_postgres"; fi
    if grep -q "|${pin_caddy}\$" <<<"$running_images"; then ok "running Caddy matches pin ($pin_caddy)"; else bad "running Caddy does not match pin $pin_caddy"; fi

    # Container hardening.
    while IFS='|' read -r name image; do
        [ -n "$name" ] || continue
        sec="$(docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$name" 2>/dev/null || true)"
        grep -q 'no-new-privileges' <<<"$sec" && ok "container $name: no-new-privileges" || bad "container $name: missing no-new-privileges"
        caps="$(docker inspect -f '{{json .HostConfig.CapDrop}}' "$name" 2>/dev/null || true)"
        grep -q '"ALL"' <<<"$caps" && ok "container $name: cap_drop ALL" || bad "container $name: cap_drop ALL missing"
        mem="$(docker inspect -f '{{.HostConfig.Memory}}' "$name" 2>/dev/null || echo 0)"
        [ "${mem:-0}" -gt 0 ] && ok "container $name: memory limit set" || bad "container $name: no memory limit"
        pids="$(docker inspect -f '{{.HostConfig.PidsLimit}}' "$name" 2>/dev/null || echo 0)"
        [ "${pids:-0}" -gt 0 ] && ok "container $name: pids limit set" || bad "container $name: no pids limit"
        lc="$(docker inspect -f '{{.HostConfig.LogConfig.Type}} {{json .HostConfig.LogConfig.Config}}' "$name" 2>/dev/null || true)"
        if grep -q 'json-file' <<<"$lc" && grep -q 'max-size' <<<"$lc"; then ok "container $name: log rotation"; else bad "container $name: log rotation not configured"; fi
        ro="$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$name" 2>/dev/null || true)"
        if [ "$ro" = "true" ]; then ok "container $name: read-only rootfs"; else warn "container $name: rootfs writable (documented exception)"; fi
        user="$(docker inspect -f '{{.Config.User}}' "$name" 2>/dev/null || true)"
        case "$name" in
            *keycloak-tools*) : ;;
            *keycloak*) [ "$user" = "1000" ] || [ "$user" = "1000:0" ] && ok "container $name: non-root user ($user)" || bad "container $name: unexpected user '$user'" ;;
            *caddy*) ok "container $name: caddy user '$user' (root retained for :80/:443, cap_drop+NET_BIND_SERVICE)" ;;
            *postgres*) ok "container $name: postgres entrypoint user '$user' (drops to postgres)" ;;
            *)
                case "$user" in
                    0|root|'') bad "container $name: runs as root/empty user" ;;
                    *) ok "container $name: non-root user ($user)" ;;
                esac
                ;;
        esac
    done <<<"$running_images"
else
    bad "docker not found"
fi

# Keycloak realm hardening + clients (admin token preferred via automation).
token="$(admin_token 2>/dev/null || true)"
if [ -z "$token" ]; then
    bad "Keycloak admin token unavailable (automation/admin credentials)"
else
    ok "Keycloak admin token obtained"
    api_m() { kc_probe "$1" "/admin/realms/master$2" -H "Authorization: Bearer $token" "${@:3}"; }
    api_p() { kc_probe "$1" "/admin/realms/${REALM_NAME}$2" -H "Authorization: Bearer $token" "${@:3}"; }
    master="$(api_m GET "" 2>/dev/null || true)"
    if jq -e '.bruteForceProtected == true and (.passwordPolicy // "") != ""' >/dev/null 2>&1 <<<"$master"; then
        ok "master realm: brute-force + password policy"
    else
        bad "master realm: brute-force/password policy missing"
    fi
    if jq -e '.eventsEnabled == true and .adminEventsEnabled == true' >/dev/null 2>&1 <<<"$master"; then
        ok "master realm: audit events enabled"
    else
        bad "master realm: audit events disabled"
    fi
    auto_id="${KC_AUTOMATION_CLIENT_ID:-playos-automation}"
    auto_client="$(api_m GET "/clients?clientId=$auto_id" 2>/dev/null | jq -r '.[0] // empty' 2>/dev/null || true)"
    if [ -n "$auto_client" ] && jq -e '.serviceAccountsEnabled == true and .publicClient == false and .directAccessGrantsEnabled == false' >/dev/null 2>&1 <<<"$auto_client"; then
        ok "master automation client '$auto_id' present and least-privilege"
    else
        bad "master automation client '$auto_id' missing or misconfigured"
    fi
    admin_user="${KC_ADMIN_USERNAME:-${KC_BOOTSTRAP_ADMIN_USERNAME:-playos-admin}}"
    admin_rep="$(api_m GET "/users?username=$admin_user&exact=true" 2>/dev/null | jq -r '.[0] // empty' 2>/dev/null || true)"
    if [ -n "$admin_rep" ]; then
        admin_uid="$(jq -r '.id // empty' <<<"$admin_rep")"
        admin_creds="$(api_m GET "/users/$admin_uid/credentials" 2>/dev/null || true)"
        if jq -e 'map(select(.type=="otp" or .type=="totp")) | length > 0' >/dev/null 2>&1 <<<"$admin_creds"; then
            ok "master admin '$admin_user': TOTP credential enrolled"
        elif jq -e '(.requiredActions // []) | index("CONFIGURE_TOTP") != null' >/dev/null 2>&1 <<<"$admin_rep"; then
            warn "master admin '$admin_user': TOTP enrollment pending (operator must enroll on next admin login)"
        else
            bad "master admin '$admin_user': no TOTP credential and no CONFIGURE_TOTP required action"
        fi
    else
        bad "master admin '$admin_user' not found"
    fi
    admin_cli="$(api_m GET "/clients?clientId=admin-cli" 2>/dev/null | jq -r '.[0] // empty' 2>/dev/null || true)"
    if [ -n "$admin_cli" ] && jq -e '.directAccessGrantsEnabled == false' >/dev/null 2>&1 <<<"$admin_cli"; then
        ok "master client admin-cli: direct grants disabled"
    else
        warn "master client admin-cli: direct grants still enabled (acceptable during bootstrap only)"
    fi

    realm_rep="$(api_p GET "" 2>/dev/null || true)"
    if jq -e '.passwordPolicy == "length(12)" and .bruteForceProtected == true' >/dev/null 2>&1 <<<"$realm_rep"; then
        ok "realm '$REALM_NAME': password policy length(12) + brute-force"
    else
        bad "realm '$REALM_NAME': password policy/brute-force not hardened"
    fi
    if jq -e '.eventsEnabled == true and .adminEventsEnabled == true and .adminEventsDetailsEnabled == false' >/dev/null 2>&1 <<<"$realm_rep"; then
        ok "realm '$REALM_NAME': audit events enabled (details off)"
    else
        bad "realm '$REALM_NAME': audit events misconfigured"
    fi
    smtp_expected=false
    if [ -n "$SMTP_HOST" ] && [ -n "$SMTP_FROM" ]; then smtp_expected=true; fi
    if jq -e --argjson smtp "$smtp_expected" '.verifyEmail == $smtp and .resetPasswordAllowed == $smtp' >/dev/null 2>&1 <<<"$realm_rep"; then
        ok "realm '$REALM_NAME': verifyEmail/resetPasswordAllowed match SMTP configuration ($smtp_expected)"
    else
        bad "realm '$REALM_NAME': verifyEmail/resetPasswordAllowed differ from SMTP configuration"
    fi
    if [ "$smtp_expected" = false ]; then
        warn "SMTP not configured: email verification + password reset disabled (operator action)"
    fi
    for cid in playos-web playos-device playos-accountd playos-cli; do
        c="$(api_p GET "/clients?clientId=$cid" 2>/dev/null | jq -r '.[0].clientId // empty' 2>/dev/null || true)"
        [ "$c" = "$cid" ] && ok "client '$cid' present" || bad "client '$cid' missing"
    done
    pub="$(api_p GET "/clients?clientId=playos-publisher" 2>/dev/null | jq -r '.[0].clientId // empty' 2>/dev/null || true)"
    if [ "$pub" = "playos-publisher" ]; then ok "client 'playos-publisher' present"; else warn "client 'playos-publisher' absent (Sprint 118 not applied yet)"; fi
    dev="$(api_p GET "/clients?clientId=playos-device" 2>/dev/null | jq -r '.[0].directAccessGrantsEnabled // empty' 2>/dev/null || true)"
    [ "$dev" = "true" ] && ok "client 'playos-device': password grant retained (S25 daemon requirement)" || warn "client 'playos-device': direct grants disabled (S25 device password link requires it)"
fi

# Caddy headers, admin block, TLS expiry.
if command -v curl >/dev/null 2>&1; then
    hdrs="$(curl -sS --max-time 15 -D - -o /dev/null "$ORIGIN/" 2>/dev/null || true)"
    for pair in \
        'strict-transport-security:Strict-Transport-Security' \
        'x-content-type-options:X-Content-Type-Options' \
        'x-frame-options:X-Frame-Options' \
        'referrer-policy:Referrer-Policy' \
        'permissions-policy:Permissions-Policy'; do
        key="${pair%%:*}"; label="${pair##*:}"
        if grep -qi "^${key}:" <<<"$hdrs"; then ok "Caddy: $label present"; else bad "Caddy: $label missing"; fi
    done
    if grep -qi '^server:[[:space:]]*caddy' <<<"$hdrs"; then bad "Caddy: Server header exposed"; else ok "Caddy: Server header suppressed"; fi
    for path in /admin/ /realms/master/.well-known/openid-configuration; do
        code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$ORIGIN$path" 2>/dev/null || echo 000)"
        if [ "$code" = "403" ] || [ "$code" = "404" ]; then ok "public $path denied ($code)"; else bad "public $path reachable ($code)"; fi
    done
    hostport="${ORIGIN#https://}"; host="${hostport%%/*}"; host="${host%%:*}"
    if command -v openssl >/dev/null 2>&1; then
        if openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null \
            | openssl x509 -noout -checkend 1209600 >/dev/null 2>&1; then
            ok "TLS certificate valid for >14 days ($host)"
        else
            bad "TLS certificate missing or expires within 14 days ($host)"
        fi
    fi
else
    bad "curl not found"
fi

# Hosted marketplace (Sprint 118): public routes, headers, fallback and TLS.
STORE_DOMAIN="${MARKETPLACE_DOMAIN:-store.playos.dev}"
STORE_ORIGIN="${MARKETPLACE_ORIGIN:-https://$STORE_DOMAIN}"
if command -v curl >/dev/null 2>&1; then
    for path in /healthz /api/v1/marketplace/store /api/v1/marketplace/catalog.json; do
        code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$STORE_ORIGIN$path" 2>/dev/null || echo 000)"
        if [ "$code" = "200" ]; then ok "marketplace $path -> 200"; else bad "marketplace $path -> HTTP $code"; fi
    done
    store_meta="$(curl -sS --max-time 15 "$STORE_ORIGIN/api/v1/marketplace/store" 2>/dev/null || true)"
    if jq -e '.ok == true and .store_id == "official" and (.public_key | type == "string" and length > 0) and (.catalog_url | endswith("/api/v1/marketplace/catalog.json"))' >/dev/null 2>&1 <<<"$store_meta"; then
        ok "marketplace store metadata (store_id=official, catalog_url present)"
    else
        bad "marketplace store metadata missing/invalid"
    fi
    beta_code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$STORE_ORIGIN/api/v1/marketplace/catalog.json?channel=beta" 2>/dev/null || echo 000)"
    if [ "$beta_code" = "200" ]; then ok "marketplace channel catalog ?channel=beta -> 200"; else bad "marketplace channel catalog -> HTTP $beta_code"; fi
    audit_code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$STORE_ORIGIN/api/v1/marketplace/admin/audit" 2>/dev/null || echo 000)"
    if [ "$audit_code" = "401" ]; then ok "marketplace admin audit requires auth (401)"; else bad "marketplace admin audit -> HTTP $audit_code (expected 401)"; fi
    store_cat="$(curl -sS --max-time 15 "$STORE_ORIGIN/api/v1/marketplace/catalog.json" 2>/dev/null || true)"
    if jq -e '.catalog_version == 1 and .store_id == "official" and (.signature | type == "string" and length > 0)' >/dev/null 2>&1 <<<"$store_cat"; then
        ok "marketplace catalog signed and valid ($(jq -r '.items | length' <<<"$store_cat") item(s))"
    else
        bad "marketplace catalog missing/invalid/unsigned"
    fi
    portal_body="$(curl -sS --max-time 15 "$STORE_ORIGIN/" 2>/dev/null || true)"
    if grep -q 'PlayOS Store' <<<"$portal_body" && grep -q 'assets/portal.js' <<<"$portal_body"; then
        ok "marketplace portal / serves the PlayOS Store front page"
    else
        bad "marketplace portal / missing or not the store portal"
    fi
    code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$STORE_ORIGIN/app/com.example.nonexistent" 2>/dev/null || echo 000)"
    if [ "$code" = "404" ]; then ok "marketplace portal unknown app -> 404"; else bad "marketplace portal unknown app -> HTTP $code"; fi
    cors_hdrs="$(curl -sS --max-time 15 -D - -o /dev/null -H "Origin: $STORE_ORIGIN" "$ORIGIN/auth/session" 2>/dev/null || true)"
    if grep -qi "^access-control-allow-origin:[[:space:]]*${STORE_ORIGIN}" <<<"$cors_hdrs" \
        && grep -qi '^access-control-allow-credentials:[[:space:]]*true' <<<"$cors_hdrs"; then
        ok "BFF /auth/session allows the store origin with credentials"
    else
        bad "BFF /auth/session CORS missing for $STORE_ORIGIN"
    fi
    cors_bad="$(curl -sS --max-time 15 -D - -o /dev/null -H "Origin: https://evil.invalid" "$ORIGIN/auth/session" 2>/dev/null || true)"
    if grep -qi '^access-control-allow-origin:' <<<"$cors_bad"; then
        bad "BFF /auth/session grants CORS to an unlisted origin"
    else
        ok "BFF /auth/session rejects unlisted CORS origins"
    fi
    mk_hdrs="$(curl -sS --max-time 15 -D - -o /dev/null "$STORE_ORIGIN/healthz" 2>/dev/null || true)"
    for pair in \
        'strict-transport-security:Strict-Transport-Security' \
        'x-content-type-options:X-Content-Type-Options' \
        'x-frame-options:X-Frame-Options' \
        'referrer-policy:Referrer-Policy' \
        'permissions-policy:Permissions-Policy'; do
        key="${pair%%:*}"; label="${pair##*:}"
        if grep -qi "^${key}:" <<<"$mk_hdrs"; then ok "marketplace Caddy: $label present"; else bad "marketplace Caddy: $label missing"; fi
    done
    if grep -qi '^server:[[:space:]]*caddy' <<<"$mk_hdrs"; then bad "marketplace Caddy: Server header exposed"; else ok "marketplace Caddy: Server header suppressed"; fi
    code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$STORE_ORIGIN/admin/" 2>/dev/null || echo 000)"
    if [ "$code" = "403" ] || [ "$code" = "404" ]; then ok "marketplace /admin/ denied ($code)"; else bad "marketplace /admin/ reachable ($code)"; fi
    if command -v openssl >/dev/null 2>&1; then
        if openssl s_client -connect "$STORE_DOMAIN:443" -servername "$STORE_DOMAIN" </dev/null 2>/dev/null \
            | openssl x509 -noout -checkend 1209600 >/dev/null 2>&1; then
            ok "marketplace TLS certificate valid for >14 days ($STORE_DOMAIN)"
        else
            bad "marketplace TLS certificate missing or expires within 14 days ($STORE_DOMAIN)"
        fi
    fi
else
    bad "curl not found (marketplace checks skipped)"
fi
if findmnt -n -o FSTYPE,SOURCE /srv/marketplace >/dev/null 2>&1; then
    fs_type="$(findmnt -n -o FSTYPE /srv/marketplace)"
    fs_src="$(findmnt -n -o SOURCE /srv/marketplace)"
    if [ "$fs_type" = "ext4" ] && [ "$fs_src" != "/dev/sda1" ] && [ "$fs_src" != "overlay" ]; then
        ok "marketplace volume: /srv/marketplace is a separate ext4 mount ($fs_src)"
    else
        bad "marketplace volume: /srv/marketplace is not the dedicated ext4 volume ($fs_type $fs_src)"
    fi
    vol_owner="$(stat -c %u /srv/marketplace 2>/dev/null || echo '?')"
    [ "$vol_owner" = "65532" ] && ok "marketplace volume: /srv/marketplace owned by 65532" || bad "marketplace volume: /srv/marketplace owner is $vol_owner (want 65532)"
    pct="$(df --output=pcent /srv/marketplace 2>/dev/null | tail -1 | tr -dc '0-9')"
    if [ -n "$pct" ] && [ "$pct" -le 80 ]; then
        ok "marketplace volume: ${pct}% used"
    elif [ -n "$pct" ] && [ "$pct" -le 90 ]; then
        warn "marketplace volume: ${pct}% used (plan resize/cleanup)"
    else
        bad "marketplace volume: ${pct:-?}% used"
    fi
else
    bad "marketplace volume: /srv/marketplace is not mounted"
fi
store_key_path="${PLAYOS_MARKETPLACE_STORE_KEY_PATH:-$IDENTITY_DIR/marketplace/store-key.sec}"
case "$store_key_path" in /*) : ;; *) store_key_path="$IDENTITY_DIR/$store_key_path" ;; esac
if [ -f "$store_key_path" ]; then
    key_owner="$(stat -c %u "$store_key_path" 2>/dev/null || echo '?')"
    key_mode="$(stat -c %a "$store_key_path" 2>/dev/null || echo '?')"
    if [ "$key_owner" = "65532" ] && [ "$key_mode" = "600" ]; then
        ok "marketplace store key: present, owned by 65532 mode 600"
    else
        bad "marketplace store key: owner=$key_owner mode=$key_mode (want 65532/600)"
    fi
else
    bad "marketplace store key: missing at $store_key_path"
fi

# Backups: local dump freshness, restic snapshot + restore drill marker.
if find "$BACKUP_DIR" -maxdepth 1 -name '*.sql' -mmin -2160 2>/dev/null | grep -q .; then
    ok "backups: local SQL dump newer than 36h"
else
    bad "backups: no local SQL dump newer than 36h in $BACKUP_DIR"
fi
restic_repo="${PLAYOS_BACKUP_OFFSITE_REPOSITORY:-}"
if [ -z "$restic_repo" ]; then
    restic_repo="$BACKUP_DIR/restic-repo"
    warn "backups: offsite restic repository not configured (local encrypted repo only; operator action)"
fi
passfile="${PLAYOS_BACKUP_OFFSITE_PASSWORD_FILE:-/root/.playos-backup-password}"
if command -v restic >/dev/null 2>&1 && [ -r "$passfile" ]; then
    snap_json="$(RESTIC_REPOSITORY="$restic_repo" RESTIC_PASSWORD_FILE="$passfile" \
        restic snapshots --json --tag playos-identity 2>/dev/null || true)"
    snap_time="$(jq -r '.[-1].time // empty' 2>/dev/null <<<"$snap_json" || true)"
    if [ -n "$snap_time" ]; then
        snap_epoch="$(date -d "$snap_time" +%s 2>/dev/null || echo 0)"
        age_h=$(( ($(date +%s) - snap_epoch) / 3600 ))
        if [ "$age_h" -le 36 ]; then ok "backups: restic snapshot is current (${snap_time})"; else bad "backups: restic snapshot stale (${age_h}h old)"; fi
        if RESTIC_REPOSITORY="$restic_repo" RESTIC_PASSWORD_FILE="$passfile" restic ls latest 2>/dev/null | grep -q '/env$'; then
            ok "backups: latest restic snapshot contains identity .env"
        else
            bad "backups: latest restic snapshot missing identity .env"
        fi
        if [ -f "$store_key_path" ]; then
            if RESTIC_REPOSITORY="$restic_repo" RESTIC_PASSWORD_FILE="$passfile" restic ls latest 2>/dev/null | grep -q '/store-key.sec$'; then
                ok "backups: latest restic snapshot contains the marketplace store key"
            else
                bad "backups: latest restic snapshot missing the marketplace store key"
            fi
        fi
    else
        bad "backups: no restic snapshot for tag playos-identity"
    fi
else
    bad "backups: restic or password file missing"
fi
if [ -f "$BACKUP_DIR/restore-drill.ok" ]; then
    drill_time="$(cat "$BACKUP_DIR/restore-drill.ok" 2>/dev/null || true)"
    drill_epoch="$(date -d "$drill_time" +%s 2>/dev/null || echo 0)"
    drill_age_d=$(( ($(date +%s) - drill_epoch) / 86400 ))
    if [ "$drill_age_d" -le 30 ]; then ok "backups: restore drill verified ${drill_time}"; else warn "backups: restore drill older than 30 days"; fi
else
    warn "backups: restore drill marker missing (run identity/scripts/restore-drill.sh)"
fi

echo
echo "security audit: $fail failure(s), $warn warning(s)"
[ "$fail" -eq 0 ] || exit 1
