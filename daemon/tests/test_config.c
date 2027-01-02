/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_file(const char *path, const char *data)
{
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(data, f);
    fclose(f);
}

static int fail(const char *msg)
{
    fprintf(stderr, "test_config: %s\n", msg);
    return 1;
}

int main(void)
{
    char dir[] = "/tmp/playos-account-config-XXXXXX";
    if (!mkdtemp(dir)) return fail("mkdtemp");
    char cfgdir[512], path[512], err[256];
    snprintf(cfgdir, sizeof(cfgdir), "%s/config", dir);
    mkdir(dir, 0700);
    mkdir(cfgdir, 0700);

    /* Defaults on a fresh device (no universe-* files): public PlayOS identity. */
    struct account_config defcfg;
    if (config_load(&defcfg, dir, "/tmp/run", err, sizeof(err)) != 0)
        return fail(err);
    if (strcmp(defcfg.universe_url, "https://auth.playos.dev") != 0 ||
        strcmp(defcfg.realm, "playos") != 0 ||
        strcmp(defcfg.tenant, "playos") != 0)
        return fail("default identity config");

    snprintf(path, sizeof(path), "%s/universe-url", cfgdir);
    write_file(path, "https://auth.example.test/");
    snprintf(path, sizeof(path), "%s/universe-realm", cfgdir);
    write_file(path, "tenant2");
    snprintf(path, sizeof(path), "%s/universe-tenant", cfgdir);
    write_file(path, "tenant2");
    snprintf(path, sizeof(path), "%s/universe-activate-url", cfgdir);
    write_file(path, "https://auth.example.test/activate");
    char ca[512];
    snprintf(ca, sizeof(ca), "%s/ca.pem", dir);
    write_file(ca, "dummy");
    snprintf(path, sizeof(path), "%s/universe-ca-bundle", cfgdir);
    write_file(path, ca);

    struct account_config cfg;
    if (config_load(&cfg, dir, "/tmp/run", err, sizeof(err)) != 0)
        return fail(err);
    if (strcmp(cfg.universe_url, "https://auth.example.test") != 0 ||
        strcmp(cfg.realm, "tenant2") != 0 ||
        strcmp(cfg.tenant, "tenant2") != 0 ||
        strcmp(cfg.activate_url, "https://auth.example.test/activate") != 0)
        return fail("config values");

    /* Invalid http URL must fail validation. */
    snprintf(path, sizeof(path), "%s/universe-url", cfgdir);
    write_file(path, "http://insecure.example.test");
    if (config_load(&cfg, dir, "/tmp/run", err, sizeof(err)) == 0)
        return fail("http URL accepted");

    /* Invalid realm rejected. */
    write_file(path, "https://auth.example.test");
    snprintf(path, sizeof(path), "%s/universe-realm", cfgdir);
    write_file(path, "bad realm!");
    if (config_load(&cfg, dir, "/tmp/run", err, sizeof(err)) == 0)
        return fail("bad realm accepted");
    write_file(path, "tenant2");

    /* Profile registry existence. */
    snprintf(path, sizeof(path), "%s/profiles.json", cfgdir);
    write_file(path, "{\"v\":1,\"profiles\":[{\"id\":\"default\"},{\"id\":\"u5\"}]}");
    if (!path_profile_exists(&cfg, "default") || !path_profile_exists(&cfg, "u5"))
        return fail("profile exists");
    if (path_profile_exists(&cfg, "missing"))
        return fail("missing profile accepted");
    if (path_profile_exists(&cfg, "../profile"))
        return fail("invalid profile accepted");

    puts("test_config: OK");
    return 0;
}
