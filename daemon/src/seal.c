#include "daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "monocypher.h"

#define SEAL_MAGIC "PLSA1"
#define SEAL_MAGIC_LEN 5
#define SEAL_NONCE_LEN 24
#define SEAL_TAG_LEN 16

static int ensure_path_components(const char *path, mode_t final_mode)
{
    char tmp[P25_PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
        return -1;
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] != '/') continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
        tmp[i] = '/';
    }
    if (mkdir(tmp, final_mode) != 0) {
        if (errno != EEXIST) return -1;
    }
    return chmod(tmp, final_mode);
}

static int mkdir_parent(const char *file, mode_t mode)
{
    char dir[P25_PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", file) >= (int)sizeof(dir))
        return -1;
    char *slash = strrchr(dir, '/');
    if (!slash) return -1;
    *slash = '\0';
    return ensure_path_components(dir, mode);
}

static int random_bytes(uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t r = getrandom(buf + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

int account_key_load_or_create(const char *path, uint8_t key[32])
{
    if (mkdir_parent(path, 0700) < 0) return -1;
    /* Ensure the account key directory itself is 0700. */
    char dir[P25_PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", path) < (int)sizeof(dir)) {
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            chmod(dir, 0700);
        }
    }
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        uint8_t tmp[32];
        ssize_t n = read(fd, tmp, sizeof(tmp));
        close(fd);
        if (n != (ssize_t)sizeof(tmp)) {
            errno = EINVAL;
            return -1;
        }
        chmod(path, 0600);
        memcpy(key, tmp, sizeof(tmp));
        crypto_wipe(tmp, sizeof(tmp));
        return 0;
    }
    if (errno != ENOENT) return -1;

    uint8_t fresh[32];
    if (random_bytes(fresh, sizeof(fresh)) < 0) return -1;
    char tmp[P25_PATH_MAX + 32];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        crypto_wipe(fresh, sizeof(fresh));
        return -1;
    }
    if (write_all(fd, fresh, sizeof(fresh)) < 0 || fsync(fd) < 0) {
        close(fd);
        unlink(tmp);
        crypto_wipe(fresh, sizeof(fresh));
        return -1;
    }
    if (close(fd) < 0 || rename(tmp, path) < 0) {
        unlink(tmp);
        crypto_wipe(fresh, sizeof(fresh));
        return -1;
    }
    chmod(path, 0600);
    memcpy(key, fresh, sizeof(fresh));
    crypto_wipe(fresh, sizeof(fresh));
    return 0;
}

int account_seal_write(const char *path, const uint8_t key[32],
                       const char *plain, size_t plain_len)
{
    if (plain_len > 60 * 1024) return -1;
    char authdir[P25_PATH_MAX];
    if (snprintf(authdir, sizeof(authdir), "%s", path) >= (int)sizeof(authdir))
        return -1;
    char *slash = strrchr(authdir, '/');
    if (!slash) return -1;
    *slash = '\0';
    if (ensure_path_components(authdir, 0700) < 0) return -1;

    size_t total = SEAL_MAGIC_LEN + SEAL_NONCE_LEN + plain_len + SEAL_TAG_LEN;
    uint8_t *out = malloc(total);
    if (!out) return -1;
    memcpy(out, SEAL_MAGIC, SEAL_MAGIC_LEN);
    uint8_t *nonce = out + SEAL_MAGIC_LEN;
    uint8_t *ct = nonce + SEAL_NONCE_LEN;
    uint8_t *tag = ct + plain_len;
    if (random_bytes(nonce, SEAL_NONCE_LEN) < 0) {
        free(out);
        return -1;
    }
    crypto_aead_lock(ct, tag, key, nonce, NULL, 0,
                     (const uint8_t *)plain, plain_len);

    char tmp[P25_PATH_MAX + 32];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        free(out);
        return -1;
    }
    if (write_all(fd, out, total) < 0 || fsync(fd) < 0) {
        close(fd);
        unlink(tmp);
        free(out);
        return -1;
    }
    if (close(fd) < 0 || rename(tmp, path) < 0) {
        unlink(tmp);
        free(out);
        return -1;
    }
    chmod(path, 0600);
    crypto_wipe(out, total);
    free(out);
    return 0;
}

int account_seal_read(const char *path, const uint8_t key[32],
                      char *out, size_t outsz, size_t *outlen)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < 0 ||
        (size_t)st.st_size > 128 * 1024) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    size_t total = (size_t)st.st_size;
    uint8_t *buf = malloc(total ? total : 1);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t off = 0;
    while (off < total) {
        ssize_t r = read(fd, buf + off, total - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            free(buf);
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);

    int corrupt = 0;
    if (total < SEAL_MAGIC_LEN + SEAL_NONCE_LEN + SEAL_TAG_LEN ||
        memcmp(buf, SEAL_MAGIC, SEAL_MAGIC_LEN) != 0) {
        corrupt = 1;
    } else {
        const uint8_t *nonce = buf + SEAL_MAGIC_LEN;
        const uint8_t *ct = nonce + SEAL_NONCE_LEN;
        const uint8_t *tag = ct + (total - SEAL_MAGIC_LEN - SEAL_NONCE_LEN - SEAL_TAG_LEN);
        size_t ct_len = total - SEAL_MAGIC_LEN - SEAL_NONCE_LEN - SEAL_TAG_LEN;
        if (ct_len + 1 > outsz) {
            free(buf);
            errno = EOVERFLOW;
            return -1;
        }
        if (crypto_aead_unlock((uint8_t *)out, tag, key, nonce, NULL, 0,
                               ct, ct_len) != 0) {
            corrupt = 1;
        } else {
            out[ct_len] = '\0';
            if (outlen) *outlen = ct_len;
            free(buf);
            return 0;
        }
    }
    free(buf);
    if (corrupt) {
        char bad[P25_PATH_MAX + 8];
        snprintf(bad, sizeof(bad), "%s.bad", path);
        rename(path, bad);
        errno = EINVAL;
    }
    return -1;
}

int account_seal_delete(const char *path)
{
    if (unlink(path) == 0 || errno == ENOENT) return 0;
    return -1;
}
