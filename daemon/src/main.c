/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "daemon.h"
#include "ipc.h"
#include "monocypher.h"

#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define FRAME_MAX (8 + PLAYOS_ACCOUNT_IPC_BODY_MAX)
#define QUEUE_MAX 64

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static time_t now_sec(void) { return time(NULL); }

static void endpoint(const struct account_config *cfg, const char *suffix,
                     char *out, size_t outsz)
{
    snprintf(out, outsz, "%s/realms/%s%s", cfg->universe_url, cfg->realm, suffix);
}

void profile_zero_token(struct profile_state *p)
{
    if (!p) return;
    memset(p->refresh_token, 0, sizeof(p->refresh_token));
    memset(p->access_token, 0, sizeof(p->access_token));
    p->access_exp = 0;
}

int plos_send_json(int fd, const char *json)
{
    struct playos_ipc_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.version = PLAYOS_IPC_PROTOCOL_VERSION;
    msg.json_raw = (char *)json;
    msg.json_len = strlen(json);
    return playos_ipc_frame_write(fd, &msg);
}

static ssize_t plos_recv_msg(int fd, char *body, size_t bodysz, int *anc_fd)
{
    if (anc_fd) *anc_fd = -1;
    uint8_t *buf = malloc(FRAME_MAX);
    if (!buf) return -1;
    struct iovec iov = { .iov_base = buf, .iov_len = FRAME_MAX };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(fd, &mh, 0);
    if (n <= 0) goto done;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
            c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int rfd;
            memcpy(&rfd, CMSG_DATA(c), sizeof(int));
            if (anc_fd && *anc_fd < 0) *anc_fd = rfd;
            else close(rfd);
        }
    }
    if (n < 8) {
        n = -1;
        goto done;
    }
    uint32_t magic = 0, len = 0;
    memcpy(&magic, buf, 4);
    memcpy(&len, buf + 4, 4);
    if (magic != PLAYOS_IPC_MAGIC || len > PLAYOS_ACCOUNT_IPC_BODY_MAX ||
        (size_t)n < 8 + len || len + 1 > bodysz) {
        n = -1;
        goto done;
    }
    memcpy(body, buf + 8, len);
    body[len] = '\0';
    n = (ssize_t)len;
done:
    free(buf);
    return n;
}

static int peer_allowed(int fd)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) return 0;
    if (cred.uid == 0) return 1;
    return cred.uid == geteuid();
}

static int connect_socket(const char *path, int timeout_ms)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0) return -1;
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int notify_init_link_changed(const struct account_config *cfg,
                             const char *profile_id, const char *account_id)
{
    char path[P25_PATH_MAX];
    snprintf(path, sizeof(path), "%s/control.sock", cfg->run_dir);
    int fd = connect_socket(path, 2000);
    if (fd < 0) return -1;
    char jp[256], ja[128], msg[512];
    json_escape(profile_id, jp, sizeof(jp));
    json_escape(account_id, ja, sizeof(ja));
    snprintf(msg, sizeof(msg),
             "{\"v\":1,\"type\":\"AccountLinkChanged\",\"profile_id\":\"%s\",\"account_id\":\"%s\"}",
             jp, ja);
    int rc = -1;
    if (plos_send_json(fd, msg) == 0) {
        char resp[1024];
        ssize_t n = plos_recv_msg(fd, resp, sizeof(resp), NULL);
        if (n > 0) {
            int ok = 0;
            if (json_get_bool(resp, (size_t)n, "ok", &ok) == 0 && ok) rc = 0;
        }
    }
    close(fd);
    return rc;
}

void account_reply_shell(struct account_state *st, int fd, const char *json)
{
    (void)st;
    if (fd >= 0) {
        plos_send_json(fd, json);
        close(fd);
    }
}

void account_reply_game(struct account_state *st, pid_t pid, const char *json)
{
    pthread_mutex_lock(&st->lock);
    for (int i = 0; i < P25_MAX_GAMES; i++) {
        if (st->games[i].active && st->games[i].pid == pid) {
            plos_send_json(st->games[i].fd, json);
            break;
        }
    }
    pthread_mutex_unlock(&st->lock);
}

static void reply_shell_error(struct account_state *st, int fd,
                              const char *code)
{
    char msg[256];
    snprintf(msg, sizeof(msg), "{\"v\":1,\"ok\":false,\"error\":\"%s\"}", code);
    account_reply_shell(st, fd, msg);
}

static int profile_load_locked(struct account_state *st, const char *profile_id,
                               struct profile_state **out)
{
    struct profile_state *slot = NULL;
    for (int i = 0; i < P25_MAX_PROFILES; i++) {
        if (st->profiles[i].used &&
            strcmp(st->profiles[i].id, profile_id) == 0) {
            slot = &st->profiles[i];
            break;
        }
    }
    if (!slot) {
        for (int i = 0; i < P25_MAX_PROFILES; i++) {
            if (!st->profiles[i].used) {
                slot = &st->profiles[i];
                memset(slot, 0, sizeof(*slot));
                slot->used = 1;
                snprintf(slot->id, sizeof(slot->id), "%s", profile_id);
                break;
            }
        }
    }
    if (!slot) return -1;
    if (!slot->loaded) {
        char path[P25_PATH_MAX];
        path_auth_token(&st->cfg, profile_id, "refresh_token", path, sizeof(path));
        char plain[P25_MAX_TOKEN + 512];
        size_t plen = 0;
        if (account_seal_read(path, st->key, plain, sizeof(plain), &plen) == 0) {
            char acct[65] = {0}, name[P25_MAX_ACCOUNT] = {0};
            char tenant[64] = {0};
            int ok = 0;
            if (json_get_string(plain, plen, "refresh_token",
                                slot->refresh_token,
                                sizeof(slot->refresh_token)) == 0 &&
                json_get_string(plain, plen, "account_id", acct, sizeof(acct)) == 0 &&
                json_get_string(plain, plen, "tenant", tenant, sizeof(tenant)) == 0 &&
                strcmp(tenant, st->cfg.tenant) == 0) {
                (void)json_get_string(plain, plen, "display_name", name,
                                      sizeof(name));
                snprintf(slot->account_id, sizeof(slot->account_id), "%s", acct);
                snprintf(slot->display_name, sizeof(slot->display_name), "%s", name);
                slot->state = ACCT_LINKED;
                slot->access_exp = 0;
                ok = 1;
            }
            {
                volatile char *vp = plain;
                while (plen--) vp[plen] = 0;
            }
            if (!ok) slot->state = ACCT_UNLINKED;
        } else {
            slot->state = ACCT_UNLINKED;
        }
        slot->loaded = 1;
        slot->next_refresh = 0;
        slot->refresh_queued = 0;
    }
    *out = slot;
    return 0;
}

static int parse_jwt_claims(const char *token, char *sub, size_t subsz,
                            char *name, size_t namesz, char *tenant,
                            size_t tenantsz, time_t *exp)
{
    char payload[8192];
    if (jwt_payload_json(token, payload, sizeof(payload)) < 0) return -1;
    char pref[128] = {0}, email[256] = {0};
    if (json_get_string(payload, strlen(payload), "sub", sub, subsz) < 0 ||
        sub[0] == '\0')
        return -1;
    if (json_get_string(payload, strlen(payload), "tenant", tenant, tenantsz) < 0)
        return -1;
    if (json_get_string(payload, strlen(payload), "preferred_username",
                        pref, sizeof(pref)) < 0)
        pref[0] = '\0';
    if (!pref[0] &&
        json_get_string(payload, strlen(payload), "email", email,
                        sizeof(email)) == 0)
        snprintf(pref, sizeof(pref), "%s", email);
    snprintf(name, namesz, "%s", pref);
    long long e = 0;
    if (json_get_int(payload, strlen(payload), "exp", &e) == 0) *exp = (time_t)e;
    else *exp = now_sec() + 300;
    return 0;
}

static int seal_profile_token(struct account_state *st, const char *profile_id,
                              const char *refresh_token, const char *account_id,
                              const char *display_name, const char *name,
                              char *err, size_t errsz)
{
    char esc_rt[P25_MAX_TOKEN * 2], esc_acct[256], esc_name[P25_MAX_ACCOUNT * 2];
    if (json_escape(refresh_token, esc_rt, sizeof(esc_rt)) < 0 ||
        json_escape(account_id, esc_acct, sizeof(esc_acct)) < 0 ||
        json_escape(display_name, esc_name, sizeof(esc_name)) < 0) {
        snprintf(err, errsz, "io");
        return -1;
    }
    char plain[P25_MAX_TOKEN * 2 + 1024];
    int n = snprintf(plain, sizeof(plain),
                     "{\"refresh_token\":\"%s\",\"account_id\":\"%s\","
                     "\"display_name\":\"%s\",\"tenant\":\"%s\"}",
                     esc_rt, esc_acct, esc_name, st->cfg.tenant);
    if (n < 0 || (size_t)n >= sizeof(plain)) {
        snprintf(err, errsz, "io");
        return -1;
    }
    char path[P25_PATH_MAX];
    path_auth_token(&st->cfg, profile_id, name, path, sizeof(path));
    int rc = account_seal_write(path, st->key, plain, (size_t)n);
    volatile char *vp = plain;
    for (size_t i = 0; i < sizeof(plain); i++) vp[i] = 0;
    if (rc < 0) {
        snprintf(err, errsz, "io");
        return -1;
    }
    return 0;
}

static int link_success(struct account_state *st, const char *profile_id,
                        const char *access_token, const char *refresh_token,
                        char *account_name, size_t account_name_sz,
                        char *err, size_t errsz)
{
    char sub[65], name[P25_MAX_ACCOUNT], tenant[64];
    time_t exp = 0;
    if (parse_jwt_claims(access_token, sub, sizeof(sub), name, sizeof(name),
                         tenant, sizeof(tenant), &exp) < 0 ||
        strcmp(tenant, st->cfg.tenant) != 0 || !valid_name_token(sub)) {
        snprintf(err, errsz, "denied");
        return -1;
    }
    /* Sprint 182: an Early Bird account cannot link a console. The browser gate
     * blocks /activate, and this check closes the direct Keycloak device-page
     * path; admin/publisher bypass like everywhere else. */
    if (jwt_token_has_role(access_token, "earlybird") &&
        !jwt_token_has_role(access_token, "admin") &&
        !jwt_token_has_role(access_token, "publisher")) {
        snprintf(err, errsz, "earlybird");
        return -1;
    }
    if (!name[0]) snprintf(name, sizeof(name), "%s", sub);
    pthread_mutex_lock(&st->lock);
    struct profile_state *p = NULL;
    if (profile_load_locked(st, profile_id, &p) < 0) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "io");
        return -1;
    }
    if ((p->state == ACCT_LINKED || p->state == ACCT_REAUTH) &&
        p->account_id[0] && strcmp(p->account_id, sub) != 0) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "already_linked");
        return -1;
    }
    pthread_mutex_unlock(&st->lock);

    if (seal_profile_token(st, profile_id, refresh_token, sub, name,
                           "refresh_token", err, errsz) < 0)
        return -1;
    if (notify_init_link_changed(&st->cfg, profile_id, sub) != 0) {
        char path[P25_PATH_MAX];
        path_auth_token(&st->cfg, profile_id, "refresh_token", path, sizeof(path));
        account_seal_delete(path);
        snprintf(err, errsz, "io");
        return -1;
    }
    pthread_mutex_lock(&st->lock);
    if (profile_load_locked(st, profile_id, &p) == 0) {
        p->state = ACCT_LINKED;
        snprintf(p->account_id, sizeof(p->account_id), "%s", sub);
        snprintf(p->display_name, sizeof(p->display_name), "%s", name);
        snprintf(p->refresh_token, sizeof(p->refresh_token), "%s", refresh_token);
        snprintf(p->access_token, sizeof(p->access_token), "%s", access_token);
        p->access_exp = exp;
        p->next_refresh = 0;
        p->refresh_queued = 0;
        /* clear cached tickets for this profile */
        for (int i = 0; i < P25_MAX_CACHE; i++) {
            if (st->cache[i].used &&
                strcmp(st->cache[i].profile_id, profile_id) == 0)
                st->cache[i].used = 0;
        }
    }
    pthread_mutex_unlock(&st->lock);
    if (account_name) snprintf(account_name, account_name_sz, "%s", name);
    return 0;
}

static const char *curl_err_code(const struct http_resp *r)
{
    return r->curl_code == CURLE_OPERATION_TIMEDOUT ? "timeout" : "offline";
}

static void form_escape_append(const char *key, const char *val,
                               char *out, size_t outsz)
{
    char *enc = http_urlencode(val ? val : "");
    size_t o = strlen(out);
    snprintf(out + o, outsz - o, "%s%s=%s", o ? "&" : "", key,
             enc ? enc : "");
    free(enc);
}

static int oauth_token_post(struct account_state *st, const char *form,
                            long timeout_ms, struct http_resp *r)
{
    char url[640];
    endpoint(&st->cfg, "/protocol/openid-connect/token", url, sizeof(url));
    return http_post_form(&st->cfg, url, form, timeout_ms, r);
}

static int profile_refresh(struct account_state *st, const char *profile_id,
                           char *access_out, size_t access_outsz,
                           time_t *exp_out, char *err, size_t errsz)
{
    char refresh[P25_MAX_TOKEN] = {0};
    char account_id[65] = {0}, display_name[P25_MAX_ACCOUNT] = {0};
    pthread_mutex_lock(&st->lock);
    struct profile_state *p = NULL;
    if (profile_load_locked(st, profile_id, &p) < 0) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "io");
        return -1;
    }
    if (p->state == ACCT_UNLINKED || !p->refresh_token[0]) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "unlinked");
        return -1;
    }
    snprintf(refresh, sizeof(refresh), "%s", p->refresh_token);
    snprintf(account_id, sizeof(account_id), "%s", p->account_id);
    snprintf(display_name, sizeof(display_name), "%s", p->display_name);
    pthread_mutex_unlock(&st->lock);

    char form[P25_MAX_TOKEN + 512];
    form[0] = '\0';
    form_escape_append("grant_type", "refresh_token", form, sizeof(form));
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    form_escape_append("refresh_token", refresh, form, sizeof(form));
    struct http_resp r;
    int rc = oauth_token_post(st, form, 10000, &r);
    for (size_t i = 0; i < sizeof(refresh); i++) ((volatile char *)refresh)[i] = 0;
    if (rc != 0) {
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, profile_id, &p) == 0) {
            p->next_refresh = now_sec() + 30;
            p->refresh_queued = 0;
        }
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "%s", curl_err_code(&r));
        http_resp_free(&r);
        return -1;
    }
    if (r.status != 200) {
        char ecode[64] = {0};
        if (r.body) json_get_string(r.body, r.len, "error", ecode, sizeof(ecode));
        http_resp_free(&r);
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, profile_id, &p) == 0) {
            if (strcmp(ecode, "invalid_grant") == 0) {
                p->state = ACCT_REAUTH;
                p->access_token[0] = '\0';
                p->access_exp = 0;
                p->next_refresh = 0;
            } else {
                p->next_refresh = now_sec() + 30;
            }
            p->refresh_queued = 0;
        }
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, strcmp(ecode, "invalid_grant") == 0 ?
                 "reauth_required" : "offline");
        return -1;
    }
    char access[P25_MAX_TOKEN] = {0}, newrefresh[P25_MAX_TOKEN] = {0};
    int ok = json_get_string(r.body, r.len, "access_token", access, sizeof(access)) == 0 &&
             json_get_string(r.body, r.len, "refresh_token", newrefresh, sizeof(newrefresh)) == 0;
    http_resp_free(&r);
    if (!ok || !access[0] || !newrefresh[0]) {
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, profile_id, &p) == 0) {
            p->next_refresh = now_sec() + 30;
            p->refresh_queued = 0;
        }
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "offline");
        return -1;
    }
    time_t exp = 0;
    char sub[65], name[P25_MAX_ACCOUNT], tenant[64];
    if (parse_jwt_claims(access, sub, sizeof(sub), name, sizeof(name),
                         tenant, sizeof(tenant), &exp) < 0 ||
        strcmp(tenant, st->cfg.tenant) != 0) {
        snprintf(err, errsz, "denied");
        return -1;
    }
    /* Sprint 182: an account that became Early Bird / lost eligibility on
     * refresh drops to re-auth (no ticket minting; the shell shows it). */
    if (jwt_token_has_role(access, "earlybird") &&
        !jwt_token_has_role(access, "admin") &&
        !jwt_token_has_role(access, "publisher")) {
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, profile_id, &p) == 0) {
            p->state = ACCT_REAUTH;
            p->access_token[0] = '\0';
            p->access_exp = 0;
            p->next_refresh = 0;
            p->refresh_queued = 0;
        }
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "earlybird");
        return -1;
    }
    if (seal_profile_token(st, profile_id, newrefresh, account_id, display_name,
                           "refresh_token", err, errsz) < 0) {
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, profile_id, &p) == 0) {
            p->state = ACCT_REAUTH;
            p->refresh_queued = 0;
        }
        pthread_mutex_unlock(&st->lock);
        return -1;
    }
    pthread_mutex_lock(&st->lock);
    if (profile_load_locked(st, profile_id, &p) == 0) {
        p->state = ACCT_LINKED;
        snprintf(p->refresh_token, sizeof(p->refresh_token), "%s", newrefresh);
        snprintf(p->access_token, sizeof(p->access_token), "%s", access);
        p->access_exp = exp;
        p->next_refresh = 0;
        p->refresh_queued = 0;
    }
    pthread_mutex_unlock(&st->lock);
    if (access_out) snprintf(access_out, access_outsz, "%s", access);
    if (exp_out) *exp_out = exp;
    return 0;
}

static int ensure_access_token(struct account_state *st, const char *profile_id,
                               char *tok, size_t toksz, char *err,
                               size_t errsz)
{
    time_t exp = 0;
    pthread_mutex_lock(&st->lock);
    struct profile_state *p = NULL;
    if (profile_load_locked(st, profile_id, &p) < 0) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "io");
        return -1;
    }
    if (p->state == ACCT_UNLINKED) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "unlinked");
        return -1;
    }
    if (p->state == ACCT_REAUTH) {
        pthread_mutex_unlock(&st->lock);
        snprintf(err, errsz, "reauth_required");
        return -1;
    }
    if (p->access_token[0] && p->access_exp > now_sec() + 60) {
        snprintf(tok, toksz, "%s", p->access_token);
        pthread_mutex_unlock(&st->lock);
        return 0;
    }
    pthread_mutex_unlock(&st->lock);
    return profile_refresh(st, profile_id, tok, toksz, &exp, err, errsz);
}

static int ticket_cache_get(struct account_state *st, const char *profile_id,
                            const char *account_id, const char *game_id,
                            const char *service, char *out, size_t outsz,
                            long *remaining)
{
    pthread_mutex_lock(&st->lock);
    time_t now = now_sec();
    int found = -1;
    for (int i = 0; i < P25_MAX_CACHE; i++) {
        struct ticket_cache *c = &st->cache[i];
        if (c->used && strcmp(c->profile_id, profile_id) == 0 &&
            strcmp(c->account_id, account_id) == 0 &&
            strcmp(c->game_id, game_id) == 0 &&
            strcmp(c->service, service) == 0) {
            if (c->exp > now + 5) {
                snprintf(out, outsz, "%s", c->ticket);
                if (remaining) *remaining = (long)(c->exp - now);
                found = 0;
            } else {
                c->used = 0;
            }
            break;
        }
    }
    pthread_mutex_unlock(&st->lock);
    return found;
}

static void ticket_cache_put(struct account_state *st, const char *profile_id,
                             const char *account_id, const char *game_id,
                             const char *service, const char *ticket,
                             time_t exp)
{
    pthread_mutex_lock(&st->lock);
    int slot = -1;
    for (int i = 0; i < P25_MAX_CACHE; i++) {
        if (st->cache[i].used &&
            strcmp(st->cache[i].profile_id, profile_id) == 0 &&
            strcmp(st->cache[i].account_id, account_id) == 0 &&
            strcmp(st->cache[i].game_id, game_id) == 0 &&
            strcmp(st->cache[i].service, service) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < P25_MAX_CACHE; i++) {
            if (!st->cache[i].used) { slot = i; break; }
        }
    }
    if (slot >= 0) {
        struct ticket_cache *c = &st->cache[slot];
        memset(c, 0, sizeof(*c));
        c->used = 1;
        snprintf(c->profile_id, sizeof(c->profile_id), "%s", profile_id);
        snprintf(c->account_id, sizeof(c->account_id), "%s", account_id);
        snprintf(c->game_id, sizeof(c->game_id), "%s", game_id);
        snprintf(c->service, sizeof(c->service), "%s", service);
        snprintf(c->ticket, sizeof(c->ticket), "%s", ticket);
        c->exp = exp;
    }
    pthread_mutex_unlock(&st->lock);
}

/* TicketReply carries the trusted universe base URL (Sprint 112) and,
 * when known, the game title for libplayos cloud calls. Shell callers use
 * client_fd; game callers use the bound pid. */
static void ticket_reply_to(struct account_state *st, int client_fd, pid_t pid,
                            const char *err, const char *ticket,
                            long expires_in, const char *title)
{
    char msg[P25_MAX_TICKET * 2 + 2048];
    if (err) {
        snprintf(msg, sizeof(msg),
                 "{\"v\":1,\"type\":\"TicketReply\",\"ok\":false,\"error\":\"%s\"}",
                 err);
    } else {
        char esc[P25_MAX_TICKET * 2];
        char url_esc[1024] = {0};
        char title_esc[256] = {0};
        if (json_escape(ticket, esc, sizeof(esc)) < 0)
            snprintf(esc, sizeof(esc), "%s", ticket);
        (void)json_escape(st->cfg.universe_url, url_esc, sizeof(url_esc));
        if (title && title[0]) (void)json_escape(title, title_esc, sizeof(title_esc));
        snprintf(msg, sizeof(msg),
                 "{\"v\":1,\"type\":\"TicketReply\",\"ok\":true,\"ticket\":\"%s\",\"expires_in\":%ld,\"base_url\":\"%s\",\"title\":\"%s\"}",
                 esc, expires_in, url_esc, title_esc);
    }
    if (client_fd >= 0)
        account_reply_shell(st, client_fd, msg);
    else
        account_reply_game(st, pid, msg);
}

static void ticket_reply(struct account_state *st, pid_t pid, const char *err,
                         const char *ticket, long expires_in)
{
    ticket_reply_to(st, -1, pid, err, ticket, expires_in, NULL);
}

static void ticket_reply_work(struct account_state *st, struct work_item *w,
                              const char *err, const char *ticket,
                              long expires_in)
{
    ticket_reply_to(st, w->client_fd, w->game_pid, err, ticket, expires_in,
                    w->game_id);
}

static const char *status_error_code(const struct http_resp *r)
{
    if (r->curl_code != 0) return curl_err_code(r);
    if (r->status == 429) return "rate_limited";
    if (r->status >= 500) return "offline";
    return "denied";
}

static int device_link_start(struct account_state *st, int client_fd,
                             const char *profile_id)
{
    char url[640];
    endpoint(&st->cfg, "/protocol/openid-connect/auth/device", url, sizeof(url));
    char form[512];
    form[0] = '\0';
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    form_escape_append("scope", "openid profile email", form, sizeof(form));
    struct http_resp r;
    int rc = http_post_form(&st->cfg, url, form, 10000, &r);
    if (rc != 0 || r.status != 200) {
        const char *code = status_error_code(&r);
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        snprintf(st->flow.state, sizeof(st->flow.state), "error");
        snprintf(st->flow.error, sizeof(st->flow.error), "%s", code);
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, client_fd, code);
        http_resp_free(&r);
        return -1;
    }
    char devcode[256] = {0}, usercode[64] = {0}, vuri[512] = {0}, vfull[640] = {0};
    long long exp = 600, interval = 5;
    int ok = json_get_string(r.body, r.len, "device_code", devcode, sizeof(devcode)) == 0 &&
             json_get_string(r.body, r.len, "user_code", usercode, sizeof(usercode)) == 0 &&
             json_get_string(r.body, r.len, "verification_uri", vuri, sizeof(vuri)) == 0;
    (void)json_get_string(r.body, r.len, "verification_uri_complete", vfull, sizeof(vfull));
    (void)json_get_int(r.body, r.len, "expires_in", &exp);
    (void)json_get_int(r.body, r.len, "interval", &interval);
    http_resp_free(&r);
    if (!ok || interval < 1) {
        reply_shell_error(st, client_fd, "denied");
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        return -1;
    }
    const char *shown = st->cfg.activate_url[0] ? st->cfg.activate_url : vuri;
    time_t now = now_sec();
    pthread_mutex_lock(&st->lock);
    st->flow.active = 1;
    st->flow.poll_queued = 0;
    snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", profile_id);
    snprintf(st->flow.device_code, sizeof(st->flow.device_code), "%s", devcode);
    snprintf(st->flow.user_code, sizeof(st->flow.user_code), "%s", usercode);
    snprintf(st->flow.url, sizeof(st->flow.url), "%s", shown);
    snprintf(st->flow.url_complete, sizeof(st->flow.url_complete), "%s",
             vfull[0] ? vfull : vuri);
    st->flow.expires_at = now + (time_t)exp;
    st->flow.interval = (int)interval;
    st->flow.next_poll = now + (time_t)interval;
    snprintf(st->flow.state, sizeof(st->flow.state), "pending");
    st->flow.error[0] = '\0';
    st->flow.account_name[0] = '\0';
    pthread_mutex_unlock(&st->lock);

    char js_uc[128], js_url[1024], js_full[1280], msg[2048];
    json_escape(usercode, js_uc, sizeof(js_uc));
    json_escape(shown, js_url, sizeof(js_url));
    json_escape(vfull[0] ? vfull : vuri, js_full, sizeof(js_full));
    snprintf(msg, sizeof(msg),
             "{\"v\":1,\"ok\":true,\"code\":\"%s\",\"url\":\"%s\",\"url_complete\":\"%s\",\"expires_in\":%lld,\"interval\":%lld}",
             js_uc, js_url, js_full, exp, interval);
    account_reply_shell(st, client_fd, msg);
    return 0;
}

static void device_poll_once(struct account_state *st)
{
    char devcode[256] = {0}, profile_id[65] = {0};
    int interval = 5;
    pthread_mutex_lock(&st->lock);
    if (!st->flow.active || strcmp(st->flow.state, "pending") != 0 ||
        !st->flow.device_code[0]) {
        st->flow.poll_queued = 0;
        pthread_mutex_unlock(&st->lock);
        return;
    }
    snprintf(devcode, sizeof(devcode), "%s", st->flow.device_code);
    snprintf(profile_id, sizeof(profile_id), "%s", st->flow.profile_id);
    interval = st->flow.interval;
    pthread_mutex_unlock(&st->lock);

    char form[P25_MAX_TOKEN + 512];
    form[0] = '\0';
    form_escape_append("grant_type", "urn:ietf:params:oauth:grant-type:device_code",
                       form, sizeof(form));
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    form_escape_append("device_code", devcode, form, sizeof(form));
    struct http_resp r;
    int rc = oauth_token_post(st, form, 10000, &r);
    time_t now = now_sec();
    if (rc != 0) {
        pthread_mutex_lock(&st->lock);
        st->flow.next_poll = now + interval;
        st->flow.poll_queued = 0;
        pthread_mutex_unlock(&st->lock);
        http_resp_free(&r);
        return;
    }
    if (r.status != 200) {
        char ecode[64] = {0};
        if (r.body) json_get_string(r.body, r.len, "error", ecode, sizeof(ecode));
        http_resp_free(&r);
        pthread_mutex_lock(&st->lock);
        if (strcmp(ecode, "authorization_pending") == 0) {
            st->flow.next_poll = now + interval;
        } else if (strcmp(ecode, "slow_down") == 0) {
            st->flow.interval = interval + 5;
            st->flow.next_poll = now + st->flow.interval;
        } else if (strcmp(ecode, "expired_token") == 0) {
            snprintf(st->flow.state, sizeof(st->flow.state), "expired");
            snprintf(st->flow.error, sizeof(st->flow.error), "expired");
            st->flow.active = 0;
        } else if (strcmp(ecode, "access_denied") == 0) {
            snprintf(st->flow.state, sizeof(st->flow.state), "error");
            snprintf(st->flow.error, sizeof(st->flow.error), "denied");
            st->flow.active = 0;
        } else {
            snprintf(st->flow.state, sizeof(st->flow.state), "error");
            snprintf(st->flow.error, sizeof(st->flow.error), "%s",
                     ecode[0] ? ecode : "offline");
            st->flow.active = 0;
        }
        st->flow.poll_queued = 0;
        pthread_mutex_unlock(&st->lock);
        return;
    }
    char access[P25_MAX_TOKEN] = {0}, refresh[P25_MAX_TOKEN] = {0};
    int ok = json_get_string(r.body, r.len, "access_token", access, sizeof(access)) == 0 &&
             json_get_string(r.body, r.len, "refresh_token", refresh, sizeof(refresh)) == 0;
    http_resp_free(&r);
    if (!ok) {
        pthread_mutex_lock(&st->lock);
        snprintf(st->flow.state, sizeof(st->flow.state), "error");
        snprintf(st->flow.error, sizeof(st->flow.error), "offline");
        st->flow.active = 0;
        st->flow.poll_queued = 0;
        pthread_mutex_unlock(&st->lock);
        return;
    }
    char name[P25_MAX_ACCOUNT] = {0}, err[32] = {0};
    int lr = link_success(st, profile_id, access, refresh, name, sizeof(name),
                          err, sizeof(err));
    pthread_mutex_lock(&st->lock);
    st->flow.poll_queued = 0;
    if (lr == 0) {
        snprintf(st->flow.state, sizeof(st->flow.state), "linked");
        snprintf(st->flow.account_name, sizeof(st->flow.account_name), "%s", name);
        st->flow.error[0] = '\0';
    } else {
        snprintf(st->flow.state, sizeof(st->flow.state), "error");
        snprintf(st->flow.error, sizeof(st->flow.error), "%s", err[0] ? err : "io");
    }
    st->flow.active = 0;
    pthread_mutex_unlock(&st->lock);
}

static void password_link(struct account_state *st, struct work_item *w)
{
    char form[P25_MAX_TOKEN + 1024];
    form[0] = '\0';
    form_escape_append("grant_type", "password", form, sizeof(form));
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    form_escape_append("username", w->email, form, sizeof(form));
    form_escape_append("password", w->password, form, sizeof(form));
    form_escape_append("scope", "openid profile email", form, sizeof(form));
    struct http_resp r;
    int rc = oauth_token_post(st, form, 10000, &r);
    volatile char *vp = w->password;
    for (size_t i = 0; i < sizeof(w->password); i++) vp[i] = 0;
    if (rc != 0 || r.status != 200) {
        char ecode[64] = {0};
        if (r.body) json_get_string(r.body, r.len, "error", ecode, sizeof(ecode));
        const char *code = rc != 0 ? curl_err_code(&r) :
            (r.status == 429 ? "rate_limited" :
             (strcmp(ecode, "invalid_grant") == 0 ? "invalid_credentials" : "denied"));
        http_resp_free(&r);
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, code);
        return;
    }
    char access[P25_MAX_TOKEN] = {0}, refresh[P25_MAX_TOKEN] = {0};
    int ok = json_get_string(r.body, r.len, "access_token", access, sizeof(access)) == 0 &&
             json_get_string(r.body, r.len, "refresh_token", refresh, sizeof(refresh)) == 0;
    http_resp_free(&r);
    if (!ok) {
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, "offline");
        return;
    }
    char name[P25_MAX_ACCOUNT] = {0}, err[32] = {0};
    int lr = link_success(st, w->profile_id, access, refresh, name, sizeof(name),
                          err, sizeof(err));
    pthread_mutex_lock(&st->lock);
    st->flow.active = 0;
    if (lr == 0) {
        snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", w->profile_id);
        snprintf(st->flow.state, sizeof(st->flow.state), "linked");
        snprintf(st->flow.account_name, sizeof(st->flow.account_name), "%s", name);
    }
    pthread_mutex_unlock(&st->lock);
    char msg[512];
    if (lr == 0) {
        char en[P25_MAX_ACCOUNT * 2];
        json_escape(name, en, sizeof(en));
        snprintf(msg, sizeof(msg),
                 "{\"v\":1,\"ok\":true,\"state\":\"linked\",\"account_name\":\"%s\"}",
                 en);
        account_reply_shell(st, w->client_fd, msg);
    } else {
        reply_shell_error(st, w->client_fd, err[0] ? err : "io");
    }
}

static const char *register_error_from_resp(const struct http_resp *r)
{
    static char out[64];
    out[0] = '\0';
    if (r->curl_code != 0) return curl_err_code(r);
    char e[64] = {0};
    if (r->body) json_get_string(r->body, r->len, "error", e, sizeof(e));
    if (strcmp(e, "invalid_request") == 0 || strcmp(e, "invalid_email") == 0 ||
        strcmp(e, "invalid_username") == 0 || strcmp(e, "weak_password") == 0 ||
        strcmp(e, "email_in_use") == 0 || strcmp(e, "username_in_use") == 0 ||
        strcmp(e, "rate_limited") == 0 || strcmp(e, "offline") == 0 ||
        strcmp(e, "timeout") == 0 || strcmp(e, "denied") == 0 ||
        strcmp(e, "unsupported") == 0) {
        snprintf(out, sizeof(out), "%s", e);
        return out;
    }
    if (r->status == 429) return "rate_limited";
    if (r->status == 400) return "invalid_request";
    if (r->status == 503) return "offline";
    if (r->status == 403) return "denied";
    if (r->status == 409) {
        char msg[128] = {0};
        if (r->body) json_get_string(r->body, r->len, "message", msg, sizeof(msg));
        for (char *p = msg; *p; p++)
            if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
        if (strstr(msg, "username")) return "username_in_use";
        return "email_in_use";
    }
    return "denied";
}

static void register_link(struct account_state *st, struct work_item *w)
{
    char esc_email[520], esc_user[160], esc_name[160], esc_pass[520];
    if (json_escape(w->email, esc_email, sizeof(esc_email)) < 0 ||
        json_escape(w->username, esc_user, sizeof(esc_user)) < 0 ||
        json_escape(w->display_name, esc_name, sizeof(esc_name)) < 0 ||
        json_escape(w->password, esc_pass, sizeof(esc_pass)) < 0) {
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, "invalid_request");
        return;
    }
    char body[2048];
    int n = snprintf(body, sizeof(body),
                     "{\"email\":\"%s\",\"username\":\"%s\","
                     "\"password\":\"%s\",\"display_name\":\"%s\"}",
                     esc_email, esc_user, esc_pass, esc_name);
    memset(esc_pass, 0, sizeof(esc_pass));
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        memset(body, 0, sizeof(body));
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, "invalid_request");
        return;
    }
    char url[720];
    snprintf(url, sizeof(url), "%s/api/v1/accounts", st->cfg.universe_url);
    struct http_resp r;
    int rc = http_post_json(&st->cfg, url, NULL, body, 15000, &r);
    memset(body, 0, sizeof(body));
    if (rc != 0 || r.status != 201) {
        const char *code = register_error_from_resp(&r);
        http_resp_free(&r);
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, code && code[0] ? code : "offline");
        return;
    }
    http_resp_free(&r);

    /* Account exists; link the profile using the playos-device password grant. */
    char form[P25_MAX_TOKEN + 1024];
    form[0] = '\0';
    form_escape_append("grant_type", "password", form, sizeof(form));
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    form_escape_append("username", w->email, form, sizeof(form));
    form_escape_append("password", w->password, form, sizeof(form));
    form_escape_append("scope", "openid profile email", form, sizeof(form));
    rc = oauth_token_post(st, form, 10000, &r);
    volatile char *vp = w->password;
    for (size_t i = 0; i < sizeof(w->password); i++) vp[i] = 0;
    if (rc != 0 || r.status != 200) {
        http_resp_free(&r);
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, "link_failed");
        return;
    }
    char access[P25_MAX_TOKEN] = {0}, refresh[P25_MAX_TOKEN] = {0};
    int ok = json_get_string(r.body, r.len, "access_token", access, sizeof(access)) == 0 &&
             json_get_string(r.body, r.len, "refresh_token", refresh, sizeof(refresh)) == 0;
    http_resp_free(&r);
    if (!ok) {
        pthread_mutex_lock(&st->lock);
        st->flow.active = 0;
        pthread_mutex_unlock(&st->lock);
        reply_shell_error(st, w->client_fd, "link_failed");
        return;
    }
    char name[P25_MAX_ACCOUNT] = {0}, err[32] = {0};
    int lr = link_success(st, w->profile_id, access, refresh, name, sizeof(name),
                          err, sizeof(err));
    memset(access, 0, sizeof(access));
    memset(refresh, 0, sizeof(refresh));
    char account_id[65] = {0};
    pthread_mutex_lock(&st->lock);
    st->flow.active = 0;
    if (lr == 0) {
        struct profile_state *p = NULL;
        if (profile_load_locked(st, w->profile_id, &p) == 0)
            snprintf(account_id, sizeof(account_id), "%s", p->account_id);
        snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", w->profile_id);
        snprintf(st->flow.state, sizeof(st->flow.state), "linked");
        snprintf(st->flow.account_name, sizeof(st->flow.account_name), "%s", name);
    }
    pthread_mutex_unlock(&st->lock);
    if (lr == 0) {
        char en[P25_MAX_ACCOUNT * 2], ei[160];
        json_escape(name, en, sizeof(en));
        json_escape(account_id, ei, sizeof(ei));
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "{\"v\":1,\"type\":\"AccountRegisterReply\",\"ok\":true,"
                 "\"state\":\"linked\",\"account_id\":\"%s\",\"account_name\":\"%s\"}",
                 ei, en);
        account_reply_shell(st, w->client_fd, msg);
    } else {
        reply_shell_error(st, w->client_fd, err[0] ? err : "link_failed");
    }
}

static void refresh_worker(struct account_state *st, struct work_item *w)
{
    char access[P25_MAX_TOKEN] = {0}, err[32] = {0};
    time_t exp = 0;
    (void)profile_refresh(st, w->profile_id, access, sizeof(access), &exp,
                          err, sizeof(err));
}

static void ticket_worker(struct account_state *st, struct work_item *w)
{
    char access[P25_MAX_TOKEN] = {0}, err[32] = {0};
    char account_id[65] = {0};
    int state = ACCT_UNLINKED;
    pthread_mutex_lock(&st->lock);
    struct profile_state *p = NULL;
    if (profile_load_locked(st, w->profile_id, &p) == 0) {
        state = p->state;
        snprintf(account_id, sizeof(account_id), "%s", p->account_id);
    }
    pthread_mutex_unlock(&st->lock);
    if (state == ACCT_UNLINKED) {
        ticket_reply_work(st, w, "unlinked", NULL, 0);
        return;
    }
    if (state == ACCT_REAUTH) {
        ticket_reply_work(st, w, "reauth_required", NULL, 0);
        return;
    }
    char cached[P25_MAX_TICKET];
    long remaining = 0;
    if (ticket_cache_get(st, w->profile_id, account_id, w->game_id,
                         w->service, cached, sizeof(cached), &remaining) == 0 &&
        remaining > 60) {
        ticket_reply_work(st, w, NULL, cached, remaining);
        return;
    }
    if (ensure_access_token(st, w->profile_id, access, sizeof(access),
                            err, sizeof(err)) != 0) {
        if (ticket_cache_get(st, w->profile_id, account_id, w->game_id,
                             w->service, cached, sizeof(cached), &remaining) == 0) {
            ticket_reply_work(st, w, NULL, cached, remaining);
        } else {
            ticket_reply_work(st, w, err, NULL, 0);
        }
        return;
    }
    char body[512];
    char esc_service[128], esc_title[128];
    json_escape(w->service, esc_service, sizeof(esc_service));
    json_escape(w->game_id, esc_title, sizeof(esc_title));
    snprintf(body, sizeof(body), "{\"service\":\"%s\",\"title\":\"%s\"}",
             esc_service, esc_title);
    char url[640];
    snprintf(url, sizeof(url), "%s/api/v1/tickets", st->cfg.universe_url);
    struct http_resp r;
    int rc = http_post_json(&st->cfg, url, access, body, 2000, &r);
    if (rc != 0 || r.status != 200) {
        const char *code = status_error_code(&r);
        http_resp_free(&r);
        if (ticket_cache_get(st, w->profile_id, account_id, w->game_id,
                             w->service, cached, sizeof(cached), &remaining) == 0) {
            ticket_reply_work(st, w, NULL, cached, remaining);
        } else {
            ticket_reply_work(st, w, code, NULL, 0);
        }
        return;
    }
    char ticket[P25_MAX_TICKET] = {0};
    long long expires_in = 300;
    int ok = json_get_string(r.body, r.len, "ticket", ticket, sizeof(ticket)) == 0 &&
             json_get_int(r.body, r.len, "expires_in", &expires_in) == 0;
    http_resp_free(&r);
    if (!ok || !ticket[0] || expires_in <= 0 || expires_in > 300) {
        ticket_reply_work(st, w, "denied", NULL, 0);
        return;
    }
    if (ticket_verify(&st->cfg, &st->jwks, ticket, w->service, w->game_id,
                      now_sec(), err, sizeof(err)) != 0) {
        ticket_reply_work(st, w, "denied", NULL, 0);
        return;
    }
    time_t exp = now_sec() + (time_t)expires_in;
    ticket_cache_put(st, w->profile_id, account_id, w->game_id, w->service,
                     ticket, exp);
    ticket_reply_work(st, w, NULL, ticket, (long)expires_in);
}

static void revoke_worker(struct account_state *st, const char *profile_id,
                          const char *refresh_token, const char *account_id)
{
    char url[640];
    endpoint(&st->cfg, "/protocol/openid-connect/revoke", url, sizeof(url));
    char form[P25_MAX_TOKEN + 512];
    form[0] = '\0';
    form_escape_append("token", refresh_token, form, sizeof(form));
    form_escape_append("token_type_hint", "refresh_token", form, sizeof(form));
    form_escape_append("client_id", "playos-device", form, sizeof(form));
    struct http_resp r;
    int rc = http_post_form(&st->cfg, url, form, 10000, &r);
    int ok = (rc == 0 && (r.status == 200 || r.status == 204 || r.status == 400));
    http_resp_free(&r);
    char pending[P25_PATH_MAX];
    path_auth_token(&st->cfg, profile_id, "revoke_pending", pending, sizeof(pending));
    if (ok) {
        account_seal_delete(pending);
        return;
    }
    /* Keep a sealed pending revocation for retry. */
    char esc_rt[P25_MAX_TOKEN * 2], esc_acct[256];
    if (json_escape(refresh_token, esc_rt, sizeof(esc_rt)) < 0 ||
        json_escape(account_id ? account_id : "", esc_acct, sizeof(esc_acct)) < 0)
        return;
    char plain[P25_MAX_TOKEN * 2 + 512];
    int n = snprintf(plain, sizeof(plain),
                     "{\"refresh_token\":\"%s\",\"account_id\":\"%s\"}",
                     esc_rt, esc_acct);
    if (n > 0 && (size_t)n < sizeof(plain))
        account_seal_write(pending, st->key, plain, (size_t)n);
}

static void retry_pending_revoke(struct account_state *st, const char *profile_id)
{
    char path[P25_PATH_MAX];
    path_auth_token(&st->cfg, profile_id, "revoke_pending", path, sizeof(path));
    char plain[P25_MAX_TOKEN + 512];
    size_t plen = 0;
    if (account_seal_read(path, st->key, plain, sizeof(plain), &plen) != 0)
        return;
    char rt[P25_MAX_TOKEN] = {0}, acct[65] = {0};
    if (json_get_string(plain, plen, "refresh_token", rt, sizeof(rt)) == 0 &&
        json_get_string(plain, plen, "account_id", acct, sizeof(acct)) == 0)
        revoke_worker(st, profile_id, rt, acct);
    memset(plain, 0, sizeof(plain));
    memset(rt, 0, sizeof(rt));
}

static void *worker_main(void *arg)
{
    struct account_state *st = arg;
    for (;;) {
        struct work_item *w = NULL;
        pthread_mutex_lock(&st->qlock);
        while (!st->q_head && !st->stopping)
            pthread_cond_wait(&st->qcond, &st->qlock);
        if (st->q_head) {
            w = st->q_head;
            st->q_head = w->next;
            if (!st->q_head) st->q_tail = NULL;
            st->q_count--;
        } else if (st->stopping) {
            pthread_mutex_unlock(&st->qlock);
            break;
        }
        pthread_mutex_unlock(&st->qlock);
        if (!w) continue;
        switch (w->type) {
        case WORK_LINK_START:
            device_link_start(st, w->client_fd, w->profile_id);
            break;
        case WORK_LINK_PASSWORD:
            password_link(st, w);
            break;
        case WORK_REGISTER:
            register_link(st, w);
            break;
        case WORK_POLL_DEVICE:
            device_poll_once(st);
            break;
        case WORK_REFRESH:
            refresh_worker(st, w);
            break;
        case WORK_TICKET:
            ticket_worker(st, w);
            break;
        case WORK_REVOKE:
            revoke_worker(st, w->profile_id, w->refresh_token, w->account_id);
            break;
        case WORK_REVOKE_PENDING:
            retry_pending_revoke(st, w->profile_id);
            break;
        default:
            break;
        }
        memset(w->password, 0, sizeof(w->password));
        memset(w->refresh_token, 0, sizeof(w->refresh_token));
        free(w);
    }
    return NULL;
}

static int queue_push(struct account_state *st, struct work_item *w)
{
    pthread_mutex_lock(&st->qlock);
    if (st->q_count >= QUEUE_MAX) {
        pthread_mutex_unlock(&st->qlock);
        return -1;
    }
    w->next = NULL;
    if (st->q_tail) st->q_tail->next = w;
    else st->q_head = w;
    st->q_tail = w;
    st->q_count++;
    pthread_cond_signal(&st->qcond);
    pthread_mutex_unlock(&st->qlock);
    return 0;
}

static struct work_item *work_new(enum work_type type)
{
    struct work_item *w = calloc(1, sizeof(*w));
    if (w) {
        w->type = type;
        w->client_fd = -1;
        w->game_fd = -1;
    }
    return w;
}

static int valid_json_type(const char *json, size_t len, const char *want)
{
    char t[64] = {0};
    if (json_get_string(json, len, "type", t, sizeof(t)) != 0) return 0;
    return strcmp(t, want) == 0;
}

static void handle_shell(struct account_state *st, int fd, const char *json,
                         size_t len)
{
    char type[64] = {0};
    if (json_get_string(json, len, "type", type, sizeof(type)) != 0) {
        reply_shell_error(st, fd, "denied");
        return;
    }
    char pid[65] = {0};
    if (strcmp(type, "ServiceTicket") == 0) {
        if (!peer_allowed(fd)) {
            reply_shell_error(st, fd, "denied");
            return;
        }
        char service[65] = {0}, title[65] = {0};
        if (json_get_string(json, len, "profile_id", pid, sizeof(pid)) != 0 ||
            !valid_profile_id(pid) ||
            !path_profile_exists(&st->cfg, pid) ||
            json_get_string(json, len, "service", service, sizeof(service)) != 0 ||
            json_get_string(json, len, "title", title, sizeof(title)) != 0 ||
            !valid_name_token(service) || !valid_name_token(title)) {
            reply_shell_error(st, fd, "denied");
            return;
        }
        struct work_item *w = work_new(WORK_TICKET);
        if (!w) {
            reply_shell_error(st, fd, "offline");
            return;
        }
        w->client_fd = fd;
        w->game_pid = 0;
        snprintf(w->profile_id, sizeof(w->profile_id), "%s", pid);
        snprintf(w->service, sizeof(w->service), "%s", service);
        snprintf(w->game_id, sizeof(w->game_id), "%s", title);
        if (queue_push(st, w) != 0) {
            free(w);
            reply_shell_error(st, fd, "busy");
        }
        return;
    }
    if (strcmp(type, "AccountLinkPoll") == 0) {
        char state[16] = "unlinked", name[P25_MAX_ACCOUNT * 2] = {0};
        char err[32] = {0};
        pthread_mutex_lock(&st->lock);
        time_t now = now_sec();
        if (st->flow.active && strcmp(st->flow.state, "pending") == 0 &&
            st->flow.expires_at > 0 && now >= st->flow.expires_at) {
            snprintf(st->flow.state, sizeof(st->flow.state), "expired");
            snprintf(st->flow.error, sizeof(st->flow.error), "expired");
            st->flow.active = 0;
        }
        if (st->flow.state[0]) {
            snprintf(state, sizeof(state), "%s", st->flow.state);
            json_escape(st->flow.account_name, name, sizeof(name));
            snprintf(err, sizeof(err), "%s", st->flow.error);
        }
        pthread_mutex_unlock(&st->lock);
        char msg[1024];
        if (strcmp(state, "error") == 0 || strcmp(state, "expired") == 0)
            snprintf(msg, sizeof(msg),
                     "{\"v\":1,\"ok\":true,\"state\":\"%s\",\"account_name\":\"%s\",\"error\":\"%s\"}",
                     state, name, err);
        else
            snprintf(msg, sizeof(msg),
                     "{\"v\":1,\"ok\":true,\"state\":\"%s\",\"account_name\":\"%s\"}",
                     state, name);
        account_reply_shell(st, fd, msg);
        return;
    }
    if (strcmp(type, "AccountCancel") == 0) {
        pthread_mutex_lock(&st->lock);
        if (st->flow.active) {
            st->flow.active = 0;
            snprintf(st->flow.state, sizeof(st->flow.state), "unlinked");
            st->flow.error[0] = '\0';
        }
        pthread_mutex_unlock(&st->lock);
        account_reply_shell(st, fd, "{\"v\":1,\"ok\":true}");
        return;
    }
    if (json_get_string(json, len, "profile_id", pid, sizeof(pid)) != 0 ||
        !valid_profile_id(pid)) {
        reply_shell_error(st, fd, "bad_profile");
        return;
    }
    if (!path_profile_exists(&st->cfg, pid)) {
        reply_shell_error(st, fd, "bad_profile");
        return;
    }
    if (strcmp(type, "AccountLinkState") == 0) {
        char state[16], name[P25_MAX_ACCOUNT * 2];
        int linked = 0;
        pthread_mutex_lock(&st->lock);
        struct profile_state *p = NULL;
        if (profile_load_locked(st, pid, &p) < 0) {
            pthread_mutex_unlock(&st->lock);
            reply_shell_error(st, fd, "io");
            return;
        }
        if (p->state == ACCT_LINKED) {
            snprintf(state, sizeof(state), "linked");
            linked = 1;
        } else if (p->state == ACCT_REAUTH) {
            snprintf(state, sizeof(state), "reauth_required");
            linked = 1;
        } else {
            snprintf(state, sizeof(state), "unlinked");
        }
        json_escape(p->display_name, name, sizeof(name));
        pthread_mutex_unlock(&st->lock);
        char msg[1024];
        snprintf(msg, sizeof(msg),
                 "{\"v\":1,\"ok\":true,\"state\":\"%s\",\"linked\":%s,\"account_name\":\"%s\"}",
                 state, linked ? "true" : "false", name);
        account_reply_shell(st, fd, msg);
        return;
    }
    if (strcmp(type, "AccountUnlink") == 0) {
        char refresh[P25_MAX_TOKEN] = {0}, acct[65] = {0};
        int had_token = 0;
        pthread_mutex_lock(&st->lock);
        struct profile_state *p = NULL;
        if (profile_load_locked(st, pid, &p) < 0) {
            pthread_mutex_unlock(&st->lock);
            reply_shell_error(st, fd, "io");
            return;
        }
        if (p->refresh_token[0]) {
            snprintf(refresh, sizeof(refresh), "%s", p->refresh_token);
            snprintf(acct, sizeof(acct), "%s", p->account_id);
            had_token = 1;
        }
        if (p->state == ACCT_LINKED || p->state == ACCT_REAUTH) had_token = 1;
        pthread_mutex_unlock(&st->lock);
        char path[P25_PATH_MAX];
        path_auth_token(&st->cfg, pid, "refresh_token", path, sizeof(path));
        account_seal_delete(path);
        pthread_mutex_lock(&st->lock);
        if (profile_load_locked(st, pid, &p) == 0) {
            p->state = ACCT_UNLINKED;
            profile_zero_token(p);
            p->account_id[0] = '\0';
            p->display_name[0] = '\0';
            p->next_refresh = 0;
            for (int i = 0; i < P25_MAX_CACHE; i++) {
                if (st->cache[i].used &&
                    strcmp(st->cache[i].profile_id, pid) == 0)
                    st->cache[i].used = 0;
            }
        }
        pthread_mutex_unlock(&st->lock);
        if (notify_init_link_changed(&st->cfg, pid, "") != 0)
            fprintf(stderr, "playos-account: unlink notify failed\n");
        if (had_token && refresh[0]) {
            struct work_item *w = work_new(WORK_REVOKE);
            if (w) {
                snprintf(w->profile_id, sizeof(w->profile_id), "%s", pid);
                snprintf(w->refresh_token, sizeof(w->refresh_token), "%s", refresh);
                snprintf(w->account_id, sizeof(w->account_id), "%s", acct);
                if (queue_push(st, w) != 0) {
                    revoke_worker(st, pid, refresh, acct);
                    free(w);
                }
            }
        }
        account_reply_shell(st, fd,
                            "{\"v\":1,\"ok\":true,\"state\":\"unlinked\"}");
        return;
    }
    if (strcmp(type, "AccountLinkStart") == 0) {
        pthread_mutex_lock(&st->lock);
        struct profile_state *p = NULL;
        if (profile_load_locked(st, pid, &p) < 0) {
            pthread_mutex_unlock(&st->lock);
            reply_shell_error(st, fd, "io");
            return;
        }
        if (st->flow.active) {
            pthread_mutex_unlock(&st->lock);
            reply_shell_error(st, fd, "busy");
            return;
        }
        if (p->state == ACCT_LINKED) {
            pthread_mutex_unlock(&st->lock);
            reply_shell_error(st, fd, "already_linked");
            return;
        }
        st->flow.active = 1;
        st->flow.poll_queued = 0;
        snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", pid);
        snprintf(st->flow.state, sizeof(st->flow.state), "pending");
        st->flow.expires_at = 0;
        pthread_mutex_unlock(&st->lock);
        struct work_item *w = work_new(WORK_LINK_START);
        if (!w) {
            reply_shell_error(st, fd, "io");
            return;
        }
        w->client_fd = fd;
        snprintf(w->profile_id, sizeof(w->profile_id), "%s", pid);
        if (queue_push(st, w) != 0) {
            free(w);
            reply_shell_error(st, fd, "busy");
        }
        return;
    }
    if (strcmp(type, "AccountLinkPassword") == 0) {
        char email[256] = {0}, password[256] = {0};
        if (json_get_string(json, len, "email", email, sizeof(email)) != 0 ||
            json_get_string(json, len, "password", password, sizeof(password)) != 0 ||
            !email[0] || !password[0]) {
            reply_shell_error(st, fd, "invalid_credentials");
            return;
        }
        pthread_mutex_lock(&st->lock);
        if (st->flow.active) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "busy");
            return;
        }
        struct profile_state *p = NULL;
        if (profile_load_locked(st, pid, &p) < 0) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "io");
            return;
        }
        if (p->state == ACCT_LINKED) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "already_linked");
            return;
        }
        st->flow.active = 1;
        st->flow.poll_queued = 0;
        snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", pid);
        snprintf(st->flow.state, sizeof(st->flow.state), "pending");
        pthread_mutex_unlock(&st->lock);
        struct work_item *w = work_new(WORK_LINK_PASSWORD);
        if (!w) {
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "io");
            return;
        }
        w->client_fd = fd;
        snprintf(w->profile_id, sizeof(w->profile_id), "%s", pid);
        snprintf(w->email, sizeof(w->email), "%s", email);
        snprintf(w->password, sizeof(w->password), "%s", password);
        memset(password, 0, sizeof(password));
        if (queue_push(st, w) != 0) {
            memset(w->password, 0, sizeof(w->password));
            free(w);
            reply_shell_error(st, fd, "busy");
        }
        return;
    }
    if (strcmp(type, "AccountRegister") == 0) {
        char email[256] = {0}, username[65] = {0}, password[256] = {0};
        char display_name[65] = {0};
        if (json_get_string(json, len, "email", email, sizeof(email)) != 0 ||
            json_get_string(json, len, "username", username, sizeof(username)) != 0 ||
            json_get_string(json, len, "password", password, sizeof(password)) != 0 ||
            !email[0] || !username[0] || !password[0]) {
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "invalid_request");
            return;
        }
        if (json_get_string(json, len, "display_name", display_name,
                            sizeof(display_name)) != 0)
            display_name[0] = '\0';
        pthread_mutex_lock(&st->lock);
        if (st->flow.active) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "busy");
            return;
        }
        struct profile_state *p = NULL;
        if (profile_load_locked(st, pid, &p) < 0) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "io");
            return;
        }
        if (p->state == ACCT_LINKED) {
            pthread_mutex_unlock(&st->lock);
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "already_linked");
            return;
        }
        st->flow.active = 1;
        st->flow.poll_queued = 0;
        snprintf(st->flow.profile_id, sizeof(st->flow.profile_id), "%s", pid);
        snprintf(st->flow.state, sizeof(st->flow.state), "pending");
        pthread_mutex_unlock(&st->lock);
        struct work_item *w = work_new(WORK_REGISTER);
        if (!w) {
            memset(password, 0, sizeof(password));
            reply_shell_error(st, fd, "io");
            return;
        }
        w->client_fd = fd;
        snprintf(w->profile_id, sizeof(w->profile_id), "%s", pid);
        snprintf(w->email, sizeof(w->email), "%s", email);
        snprintf(w->username, sizeof(w->username), "%s", username);
        snprintf(w->display_name, sizeof(w->display_name), "%s", display_name);
        snprintf(w->password, sizeof(w->password), "%s", password);
        memset(password, 0, sizeof(password));
        if (queue_push(st, w) != 0) {
            memset(w->password, 0, sizeof(w->password));
            free(w);
            reply_shell_error(st, fd, "busy");
        }
        return;
    }
    reply_shell_error(st, fd, "denied");
}

static void handle_game_bind(struct account_state *st, int fd, const char *json,
                             size_t len, int recv_fd)
{
    if (!peer_allowed(fd)) {
        if (recv_fd >= 0) close(recv_fd);
        reply_shell_error(st, fd, "denied");
        return;
    }
    char pid_s[65] = {0}, game_id[65] = {0};
    long long pid = 0;
    if (recv_fd < 0 ||
        json_get_int(json, len, "pid", &pid) != 0 || pid <= 1 ||
        json_get_string(json, len, "game_id", game_id, sizeof(game_id)) != 0 ||
        json_get_string(json, len, "profile_id", pid_s, sizeof(pid_s)) != 0 ||
        !valid_name_token(game_id) || !valid_profile_id(pid_s) ||
        !path_profile_exists(&st->cfg, pid_s)) {
        if (recv_fd >= 0) close(recv_fd);
        reply_shell_error(st, fd, "denied");
        return;
    }
    int flags = fcntl(recv_fd, F_GETFL, 0);
    if (flags >= 0) fcntl(recv_fd, F_SETFL, flags | O_NONBLOCK);
    pthread_mutex_lock(&st->lock);
    int slot = -1;
    for (int i = 0; i < P25_MAX_GAMES; i++) {
        if (!st->games[i].active) { slot = i; break; }
    }
    if (slot >= 0) {
        struct game_binding *g = &st->games[slot];
        g->active = 1;
        g->fd = recv_fd;
        g->pid = (pid_t)pid;
        snprintf(g->game_id, sizeof(g->game_id), "%s", game_id);
        snprintf(g->profile_id, sizeof(g->profile_id), "%s", pid_s);
    }
    pthread_mutex_unlock(&st->lock);
    if (slot < 0) {
        close(recv_fd);
        reply_shell_error(st, fd, "busy");
        return;
    }
    account_reply_shell(st, fd, "{\"v\":1,\"ok\":true}");
}

static void accept_client(struct account_state *st)
{
    for (;;) {
        int cfd = accept(st->server_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = { 1, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char *body = malloc(PLAYOS_ACCOUNT_IPC_BODY_MAX + 1);
        if (!body) { close(cfd); continue; }
        int anc = -1;
        ssize_t n = plos_recv_msg(cfd, body, PLAYOS_ACCOUNT_IPC_BODY_MAX + 1, &anc);
        if (n <= 0) {
            if (anc >= 0) close(anc);
            free(body);
            close(cfd);
            continue;
        }
        if (valid_json_type(body, (size_t)n, "AccountGameBind")) {
            handle_game_bind(st, cfd, body, (size_t)n, anc);
        } else {
            if (anc >= 0) close(anc);
            handle_shell(st, cfd, body, (size_t)n);
        }
        free(body);
    }
}

static void remove_game(struct account_state *st, int idx)
{
    pthread_mutex_lock(&st->lock);
    if (st->games[idx].active) {
        st->games[idx].active = 0;
        close(st->games[idx].fd);
        st->games[idx].fd = -1;
    }
    pthread_mutex_unlock(&st->lock);
}

static void handle_game_io(struct account_state *st, int gi)
{
    char *body = malloc(PLAYOS_ACCOUNT_IPC_BODY_MAX + 1);
    if (!body) return;
    int fd;
    pid_t pid;
    char profile[65], game_id[65];
    pthread_mutex_lock(&st->lock);
    fd = st->games[gi].fd;
    pid = st->games[gi].pid;
    snprintf(profile, sizeof(profile), "%s", st->games[gi].profile_id);
    snprintf(game_id, sizeof(game_id), "%s", st->games[gi].game_id);
    pthread_mutex_unlock(&st->lock);
    ssize_t n = recv(fd, body, PLAYOS_ACCOUNT_IPC_BODY_MAX + 1, 0);
    if (n <= 0) {
        free(body);
        if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            remove_game(st, gi);
        return;
    }
    if (n < 8) { free(body); return; }
    uint32_t magic = 0, len = 0;
    memcpy(&magic, body, 4);
    memcpy(&len, body + 4, 4);
    if (magic != PLAYOS_IPC_MAGIC || len > PLAYOS_ACCOUNT_IPC_BODY_MAX ||
        (size_t)n < 8 + len) {
        free(body);
        return;
    }
    char *json = malloc(len + 1);
    if (!json) { free(body); return; }
    memcpy(json, body + 8, len);
    json[len] = '\0';
    free(body);
    char type[32] = {0}, service[65] = {0};
    if (json_get_string(json, len, "type", type, sizeof(type)) == 0 &&
        strcmp(type, "Ticket") == 0 &&
        json_get_string(json, len, "service", service, sizeof(service)) == 0 &&
        valid_name_token(service)) {
        struct work_item *w = work_new(WORK_TICKET);
        if (w) {
            w->game_fd = fd;
            w->game_pid = pid;
            snprintf(w->profile_id, sizeof(w->profile_id), "%s", profile);
            snprintf(w->game_id, sizeof(w->game_id), "%s", game_id);
            snprintf(w->service, sizeof(w->service), "%s", service);
            if (queue_push(st, w) != 0) {
                free(w);
                ticket_reply(st, pid, "offline", NULL, 0);
            }
        } else {
            ticket_reply(st, pid, "offline", NULL, 0);
        }
    } else {
        ticket_reply(st, pid, "denied", NULL, 0);
    }
    free(json);
}

static void tick(struct account_state *st)
{
    time_t now = now_sec();
    struct work_item *to_queue[16];
    int nq = 0;
    pthread_mutex_lock(&st->lock);
    if (st->flow.active && strcmp(st->flow.state, "pending") == 0) {
        if (st->flow.device_code[0]) {
            if (st->flow.expires_at > 0 && now >= st->flow.expires_at) {
                snprintf(st->flow.state, sizeof(st->flow.state), "expired");
                snprintf(st->flow.error, sizeof(st->flow.error), "expired");
                st->flow.active = 0;
            } else if (!st->flow.poll_queued && now >= st->flow.next_poll) {
                st->flow.poll_queued = 1;
                struct work_item *w = work_new(WORK_POLL_DEVICE);
                if (w) {
                    snprintf(w->profile_id, sizeof(w->profile_id), "%s",
                             st->flow.profile_id);
                    to_queue[nq++] = w;
                } else {
                    st->flow.poll_queued = 0;
                }
            }
        }
    }
    for (int i = 0; i < P25_MAX_PROFILES; i++) {
        struct profile_state *p = &st->profiles[i];
        if (!p->used || !p->loaded || p->state != ACCT_LINKED ||
            p->refresh_queued || !p->refresh_token[0])
            continue;
        if (now >= p->next_refresh &&
            (!p->access_token[0] || p->access_exp <= now + 60)) {
            p->refresh_queued = 1;
            struct work_item *w = work_new(WORK_REFRESH);
            if (w) {
                snprintf(w->profile_id, sizeof(w->profile_id), "%s", p->id);
                to_queue[nq++] = w;
            } else {
                p->refresh_queued = 0;
            }
        }
        if (nq >= 16) break;
    }
    pthread_mutex_unlock(&st->lock);
    for (int i = 0; i < nq; i++) {
        if (queue_push(st, to_queue[i]) != 0)
            free(to_queue[i]);
    }
}

static int server_create(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0) return -1;
    unlink(path);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0660);
    if (geteuid() == 0 && chown(path, 0, 1000) != 0) { /* best effort */ }
    if (listen(fd, 16) < 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

static void enqueue_pending_revokes(struct account_state *st)
{
    char dir[P25_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/profiles", st->cfg.data_dir);
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!valid_profile_id(de->d_name)) continue;
        char path[P25_PATH_MAX];
        path_auth_token(&st->cfg, de->d_name, "revoke_pending", path, sizeof(path));
        if (access(path, R_OK) != 0) continue;
        struct work_item *w = work_new(WORK_REVOKE_PENDING);
        if (w) {
            snprintf(w->profile_id, sizeof(w->profile_id), "%s", de->d_name);
            if (queue_push(st, w) != 0) free(w);
        }
    }
    closedir(d);
}

int main(int argc, char **argv)
{
    const char *data_dir = "/data";
    const char *run_dir = "/run/playos";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--run-dir") == 0 && i + 1 < argc) {
            run_dir = argv[++i];
        } else {
            fprintf(stderr, "usage: playos-account [--data-dir DIR] [--run-dir DIR]\n");
            return 2;
        }
    }
    struct account_state *st = calloc(1, sizeof(*st));
    if (!st) return 1;
    char err[256] = {0};
    if (config_load(&st->cfg, data_dir, run_dir, err, sizeof(err)) < 0) {
        fprintf(stderr, "playos-account: config: %s\n", err);
        free(st);
        return 1;
    }
    char keypath[P25_PATH_MAX];
    path_key_file(&st->cfg, keypath, sizeof(keypath));
    if (account_key_load_or_create(keypath, st->key) < 0) {
        fprintf(stderr, "playos-account: cannot load device key: %s\n",
                strerror(errno));
        free(st);
        return 1;
    }
    st->key_loaded = 1;
    pthread_mutex_init(&st->lock, NULL);
    pthread_mutex_init(&st->qlock, NULL);
    pthread_cond_init(&st->qcond, NULL);
    curl_global_init(CURL_GLOBAL_DEFAULT);

    mkdir(st->cfg.run_dir, 0755);
    char sockpath[P25_PATH_MAX];
    snprintf(sockpath, sizeof(sockpath), "%s/account.sock", st->cfg.run_dir);
    st->server_fd = server_create(sockpath);
    if (st->server_fd < 0) {
        fprintf(stderr, "playos-account: cannot create %s: %s\n", sockpath,
                strerror(errno));
        free(st);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    pthread_t worker;
    if (pthread_create(&worker, NULL, worker_main, st) != 0) {
        fprintf(stderr, "playos-account: worker thread failed\n");
        close(st->server_fd);
        unlink(sockpath);
        free(st);
        return 1;
    }
    /* Load known profile ids (best effort) and retry pending revocations. */
    for (int i = 0; i < P25_MAX_PROFILES; i++) {
        (void)i;
    }
    enqueue_pending_revokes(st);
    fprintf(stderr, "playos-account: listening on %s (%s/realms/%s)\n",
            sockpath, st->cfg.universe_url, st->cfg.realm);

    while (!g_stop) {
        struct pollfd pfds[1 + P25_MAX_GAMES];
        int map[1 + P25_MAX_GAMES];
        int nfds = 1;
        pfds[0].fd = st->server_fd;
        pfds[0].events = POLLIN;
        map[0] = -1;
        pthread_mutex_lock(&st->lock);
        for (int i = 0; i < P25_MAX_GAMES; i++) {
            if (st->games[i].active) {
                pfds[nfds].fd = st->games[i].fd;
                pfds[nfds].events = POLLIN;
                map[nfds] = i;
                nfds++;
            }
        }
        pthread_mutex_unlock(&st->lock);
        int r = poll(pfds, (nfds_t)nfds, 200);
        if (r > 0) {
            if (pfds[0].revents & POLLIN) accept_client(st);
            for (int i = 1; i < nfds; i++) {
                if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                    handle_game_io(st, map[i]);
                }
            }
        }
        tick(st);
    }
    pthread_mutex_lock(&st->qlock);
    st->stopping = 1;
    pthread_cond_signal(&st->qcond);
    pthread_mutex_unlock(&st->qlock);
    pthread_join(worker, NULL);
    close(st->server_fd);
    unlink(sockpath);
    curl_global_cleanup();
    crypto_wipe(st->key, sizeof(st->key));
    free(st);
    return 0;
}
