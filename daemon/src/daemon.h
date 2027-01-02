/* SPDX-License-Identifier: MIT */
/* playos-account daemon (Sprint 25) — internal declarations. */
#ifndef PLAYOS_ACCOUNT_DAEMON_H
#define PLAYOS_ACCOUNT_DAEMON_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define P25_PATH_MAX        512
#define P25_MAX_PROFILES    64
#define P25_MAX_GAMES       64
#define P25_MAX_CACHE       128
#define P25_MAX_JWKS_KEYS   8
#define P25_MAX_TICKET      2048
#define P25_MAX_TOKEN       4096
#define P25_MAX_ACCOUNT     128
#define P25_MAX_BODY        (PLAYOS_ACCOUNT_IPC_BODY_MAX)
#define PLAYOS_ACCOUNT_IPC_BODY_MAX 65536

struct account_config {
    char data_dir[P25_PATH_MAX];
    char run_dir[P25_PATH_MAX];
    char universe_url[512];
    char realm[64];
    char tenant[64];
    char activate_url[512];
    char ca_bundle[P25_PATH_MAX];
};

enum account_link_state {
    ACCT_UNLINKED = 0,
    ACCT_LINKED = 1,
    ACCT_REAUTH = 2
};

struct profile_state {
    int   used;
    int   loaded;
    char  id[65];
    int   state;
    char  account_id[65];
    char  display_name[P25_MAX_ACCOUNT];
    char  refresh_token[P25_MAX_TOKEN];
    char  access_token[P25_MAX_TOKEN];
    time_t access_exp;
    time_t next_refresh;
    int   refresh_queued;
};

struct link_flow {
    int    active;
    int    poll_queued;
    char   profile_id[65];
    char   device_code[256];
    char   user_code[64];
    char   url[512];
    char   url_complete[640];
    time_t expires_at;
    int    interval;
    time_t next_poll;
    char   state[16];   /* pending | linked | expired | error */
    char   error[32];
    char   account_name[P25_MAX_ACCOUNT];
};

struct ticket_cache {
    int    used;
    char   profile_id[65];
    char   account_id[65];
    char   game_id[65];
    char   service[65];
    char   ticket[P25_MAX_TICKET];
    time_t exp;
};

struct game_binding {
    int    active;
    int    fd;
    pid_t  pid;
    char   game_id[65];
    char   profile_id[65];
};

struct jwks_key {
    char    kid[64];
    uint8_t pub[32];
};

struct jwks_cache {
    int    loaded;
    time_t fetched;
    struct jwks_key keys[P25_MAX_JWKS_KEYS];
    int    count;
};

enum work_type {
    WORK_LINK_START = 1,
    WORK_LINK_PASSWORD,
    WORK_REGISTER,
    WORK_POLL_DEVICE,
    WORK_REFRESH,
    WORK_TICKET,
    WORK_REVOKE,
    WORK_REVOKE_PENDING
};

struct work_item {
    enum work_type type;
    struct work_item *next;
    int    client_fd;      /* shell one-shot connection, -1 if none */
    int    game_fd;        /* game fd, -1 if none */
    pid_t  game_pid;
    char   profile_id[65];
    char   game_id[65];
    char   service[65];
    char   email[256];
    char   username[65];
    char   display_name[65];
    char   password[256];
    char   refresh_token[P25_MAX_TOKEN];
    char   account_id[65];
};

struct account_state {
    struct account_config cfg;
    uint8_t key[32];
    int key_loaded;
    pthread_mutex_t lock;
    struct profile_state profiles[P25_MAX_PROFILES];
    struct link_flow flow;
    struct ticket_cache cache[P25_MAX_CACHE];
    struct game_binding games[P25_MAX_GAMES];
    struct jwks_cache jwks;
    struct work_item *q_head;
    struct work_item *q_tail;
    int q_count;
    pthread_mutex_t qlock;
    pthread_cond_t qcond;
    int stopping;
    int server_fd;
};

/* config.c */
int config_load(struct account_config *cfg, const char *data_dir,
                const char *run_dir, char *err, size_t errsz);
int path_profile_exists(const struct account_config *cfg, const char *profile_id);
int valid_profile_id(const char *s);
int valid_name_token(const char *s);
void path_auth_token(const struct account_config *cfg, const char *profile_id,
                     const char *name, char *out, size_t outsz);
void path_key_file(const struct account_config *cfg, char *out, size_t outsz);

/* seal.c */
int account_key_load_or_create(const char *path, uint8_t key[32]);
int account_seal_write(const char *path, const uint8_t key[32],
                       const char *plain, size_t plain_len);
int account_seal_read(const char *path, const uint8_t key[32],
                      char *out, size_t outsz, size_t *outlen);
int account_seal_delete(const char *path);

/* json_util.c */
int json_get_string(const char *json, size_t len, const char *key,
                    char *out, size_t outsz);
int json_get_int(const char *json, size_t len, const char *key,
                 long long *out);
int json_get_bool(const char *json, size_t len, const char *key, int *out);
int json_get_escaped(const char *json, size_t len, const char *key,
                     char *out, size_t outsz);
int json_escape(const char *in, char *out, size_t outsz);
int json_unescape(const char *in, size_t inlen, char *out, size_t outsz);
int json_get_nested_string(const char *json, size_t len, const char *key,
                           char *out, size_t outsz);
int json_extract_array_key_strings(const char *json, size_t len,
                                   const char *array_key, const char *key,
                                   char *out, size_t outsz);

/* http.c */
struct http_resp {
    long   status;
    char  *body;
    size_t len;
    int    curl_code;
};
void http_resp_free(struct http_resp *r);
int http_post_form(const struct account_config *cfg, const char *url,
                   const char *form_body, long timeout_ms,
                   struct http_resp *out);
int http_get(const struct account_config *cfg, const char *url,
             const char *bearer, long timeout_ms, struct http_resp *out);
int http_post_json(const struct account_config *cfg, const char *url,
                   const char *bearer, const char *json_body,
                   long timeout_ms, struct http_resp *out);
char *http_urlencode(const char *s);

/* jwt.c */
int b64url_decode(const char *in, size_t inlen, uint8_t *out,
                  size_t outsz, size_t *outlen);
int jwt_payload_json(const char *token, char *out, size_t outsz);
int jwt_token_has_role(const char *token, const char *role);
int jwks_fetch(const struct account_config *cfg, struct jwks_cache *cache,
               int force_refresh);
int ticket_verify(const struct account_config *cfg, struct jwks_cache *cache,
                  const char *ticket, const char *service, const char *title,
                  time_t now, char *err, size_t errsz);
const uint8_t *jwks_find(const struct jwks_cache *cache, const char *kid);

/* main.c helpers used by worker */
int notify_init_link_changed(const struct account_config *cfg,
                             const char *profile_id, const char *account_id);
int plos_send_json(int fd, const char *json);
void account_reply_shell(struct account_state *st, int fd, const char *json);
void account_reply_game(struct account_state *st, pid_t pid, const char *json);
void profile_zero_token(struct profile_state *p);

#endif
