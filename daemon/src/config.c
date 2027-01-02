/* SPDX-License-Identifier: MIT */
#include "daemon.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
    size_t i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (i > 0) memmove(s, s + i, strlen(s + i) + 1);
}

static int read_config_file(const struct account_config *cfg, const char *name,
                            char *out, size_t outsz, int *present)
{
    char path[P25_PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/config/%s", cfg->data_dir, name) >=
        (int)sizeof(path))
        return -1;
    out[0] = '\0';
    *present = 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(out, (int)outsz, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    trim(out);
    *present = 1;
    return 0;
}

int valid_name_token(const char *s)
{
    if (!s || !*s) return 0;
    size_t n = strlen(s);
    if (n > 64) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

int valid_profile_id(const char *s)
{
    if (!s || !*s || strlen(s) > 64) return 0;
    for (size_t i = 0; s[i]; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int valid_url(const char *u, int require_https)
{
    if (!u || strlen(u) < 8) return 0;
    if (require_https) {
        if (strncmp(u, "https://", 8) != 0) return 0;
    } else if (strncmp(u, "https://", 8) != 0 && strncmp(u, "http://", 7) != 0) {
        return 0;
    }
    const char *p = strstr(u, "://");
    p = p ? p + 3 : u;
    return *p != '\0' && *p != '/';
}

int config_load(struct account_config *cfg, const char *data_dir,
                const char *run_dir, char *err, size_t errsz)
{
    memset(cfg, 0, sizeof(*cfg));
    if (snprintf(cfg->data_dir, sizeof(cfg->data_dir), "%s",
                 data_dir && *data_dir ? data_dir : "/data") >=
        (int)sizeof(cfg->data_dir) ||
        snprintf(cfg->run_dir, sizeof(cfg->run_dir), "%s",
                 run_dir && *run_dir ? run_dir : "/run/playos") >=
        (int)sizeof(cfg->run_dir)) {
        snprintf(err, errsz, "path too long");
        return -1;
    }
    snprintf(cfg->universe_url, sizeof(cfg->universe_url),
             "https://auth.playos.dev");
    snprintf(cfg->realm, sizeof(cfg->realm), "playos");
    snprintf(cfg->tenant, sizeof(cfg->tenant), "playos");
    snprintf(cfg->ca_bundle, sizeof(cfg->ca_bundle),
             "/etc/ssl/certs/ca-certificates.crt");

    char buf[512];
    int present = 0;
    if (read_config_file(cfg, "universe-url", buf, sizeof(buf), &present) < 0)
        return -1;
    if (present) snprintf(cfg->universe_url, sizeof(cfg->universe_url), "%s", buf);
    if (read_config_file(cfg, "universe-realm", buf, sizeof(buf), &present) < 0)
        return -1;
    if (present) snprintf(cfg->realm, sizeof(cfg->realm), "%s", buf);
    if (read_config_file(cfg, "universe-tenant", buf, sizeof(buf), &present) < 0)
        return -1;
    if (present) snprintf(cfg->tenant, sizeof(cfg->tenant), "%s", buf);
    if (read_config_file(cfg, "universe-activate-url", buf, sizeof(buf), &present) < 0)
        return -1;
    if (present) snprintf(cfg->activate_url, sizeof(cfg->activate_url), "%s", buf);
    if (read_config_file(cfg, "universe-ca-bundle", buf, sizeof(buf), &present) < 0)
        return -1;
    if (present) snprintf(cfg->ca_bundle, sizeof(cfg->ca_bundle), "%s", buf);

    size_t ulen = strlen(cfg->universe_url);
    while (ulen > 0 && cfg->universe_url[ulen - 1] == '/')
        cfg->universe_url[--ulen] = '\0';
    if (!valid_url(cfg->universe_url, 1)) {
        snprintf(err, errsz, "universe-url must be https://...");
        return -1;
    }
    if (!valid_profile_id(cfg->realm)) {
        snprintf(err, errsz, "invalid universe-realm");
        return -1;
    }
    if (!valid_profile_id(cfg->tenant)) {
        snprintf(err, errsz, "invalid universe-tenant");
        return -1;
    }
    if (cfg->activate_url[0] && !valid_url(cfg->activate_url, 1)) {
        snprintf(err, errsz, "universe-activate-url must be https://...");
        return -1;
    }
    if (!cfg->ca_bundle[0] || access(cfg->ca_bundle, R_OK) != 0) {
        snprintf(err, errsz, "CA bundle not readable: %s", cfg->ca_bundle);
        return -1;
    }
    return 0;
}

void path_auth_token(const struct account_config *cfg, const char *profile_id,
                     const char *name, char *out, size_t outsz)
{
    snprintf(out, outsz, "%s/profiles/%s/auth/%s", cfg->data_dir, profile_id,
             name);
}

void path_key_file(const struct account_config *cfg, char *out, size_t outsz)
{
    snprintf(out, outsz, "%s/system/account/account.key", cfg->data_dir);
}

int path_profile_exists(const struct account_config *cfg, const char *profile_id)
{
    if (!valid_profile_id(profile_id)) return 0;
    char path[P25_PATH_MAX];
    snprintf(path, sizeof(path), "%s/config/profiles.json", cfg->data_dir);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    char needle[128];
    snprintf(needle, sizeof(needle), "\"id\":\"%s\"", profile_id);
    if (strstr(buf, needle)) return 1;
    snprintf(needle, sizeof(needle), "\"id\": \"%s\"", profile_id);
    return strstr(buf, needle) != NULL;
}
