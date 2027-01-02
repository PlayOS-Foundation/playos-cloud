/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fail(const char *msg)
{
    fprintf(stderr, "test_seal: %s\n", msg);
    return 1;
}

int main(void)
{
    char dir[] = "/tmp/playos-account-seal-XXXXXX";
    if (!mkdtemp(dir)) return fail("mkdtemp");
    char keypath[512], tokenpath[512];
    snprintf(keypath, sizeof(keypath), "%s/system/account/account.key", dir);
    snprintf(tokenpath, sizeof(tokenpath), "%s/profiles/default/auth/refresh_token", dir);

    uint8_t key[32];
    if (account_key_load_or_create(keypath, key) != 0) return fail("key create");
    struct stat st;
    if (stat(keypath, &st) != 0 || (st.st_mode & 0777) != 0600) return fail("key mode");
    char keydir[512];
    snprintf(keydir, sizeof(keydir), "%s/system/account", dir);
    if (stat(keydir, &st) != 0 || (st.st_mode & 0777) != 0700) return fail("key dir mode");

    uint8_t key2[32];
    if (account_key_load_or_create(keypath, key2) != 0 ||
        memcmp(key, key2, 32) != 0)
        return fail("key reload mismatch");

    const char *plain = "{\"refresh_token\":\"rt-123\",\"account_id\":\"acct-1\"}";
    if (account_seal_write(tokenpath, key, plain, strlen(plain)) != 0)
        return fail("seal write");
    if (stat(tokenpath, &st) != 0 || (st.st_mode & 0777) != 0600)
        return fail("token mode");

    FILE *f = fopen(tokenpath, "rb");
    if (!f) return fail("open token");
    char magic[5];
    if (fread(magic, 1, 5, f) != 5 || memcmp(magic, "PLSA1", 5) != 0)
        return fail("magic");
    fclose(f);

    char out[512];
    size_t outlen = 0;
    if (account_seal_read(tokenpath, key, out, sizeof(out), &outlen) != 0)
        return fail("seal read");
    if (outlen != strlen(plain) || strcmp(out, plain) != 0)
        return fail("roundtrip mismatch");

    uint8_t wrong[32];
    memset(wrong, 0xAA, sizeof(wrong));
    if (account_seal_read(tokenpath, wrong, out, sizeof(out), &outlen) == 0)
        return fail("wrong key accepted");

    /* Corrupt file is renamed .bad and treated as unlinked. */
    if (account_seal_write(tokenpath, key, plain, strlen(plain)) != 0)
        return fail("seal rewrite");
    f = fopen(tokenpath, "r+b");
    if (!f) return fail("reopen");
    fseek(f, 6, SEEK_SET);
    int c = fgetc(f);
    fseek(f, 6, SEEK_SET);
    fputc(c ^ 0x55, f);
    fclose(f);
    if (account_seal_read(tokenpath, key, out, sizeof(out), &outlen) == 0)
        return fail("corrupt accepted");
    char bad[600];
    snprintf(bad, sizeof(bad), "%s.bad", tokenpath);
    if (access(bad, F_OK) != 0) return fail("corrupt not renamed .bad");

    if (account_seal_delete(bad) != 0) return fail("delete bad");
    puts("test_seal: OK");
    return 0;
}
