/* SPDX-License-Identifier: MIT */
#include "daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher-ed25519.h"

static const char *B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void b64url_enc(const uint8_t *in, size_t n, char *out)
{
    size_t o = 0;
    size_t i = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63];
        out[o++] = B64[v & 63];
        i += 3;
    }
    if (i + 1 == n) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
    } else if (i + 2 == n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63];
    }
    out[o] = '\0';
}

static int fail(const char *msg)
{
    fprintf(stderr, "test_jwt: %s\n", msg);
    return 1;
}

static const char *ENC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void test_b64(void)
{
    /* handled in main */
    (void)ENC;
}

int main(void)
{
    (void)test_b64;
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i + 7);
    uint8_t secret[64], pub[32];
    crypto_ed25519_key_pair(secret, pub, seed);

    struct account_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.universe_url, sizeof(cfg.universe_url), "https://tickets.example.test");
    snprintf(cfg.tenant, sizeof(cfg.tenant), "playos");
    snprintf(cfg.ca_bundle, sizeof(cfg.ca_bundle), "/nonexistent");

    struct jwks_cache cache;
    memset(&cache, 0, sizeof(cache));
    cache.loaded = 1;
    cache.fetched = 0; /* force no refresh since key present */
    cache.count = 1;
    snprintf(cache.keys[0].kid, sizeof(cache.keys[0].kid), "k1");
    memcpy(cache.keys[0].pub, pub, 32);

    const char *header = "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"k1\"}";
    char payload[512];
    long long now = (long long)time(NULL);
    snprintf(payload, sizeof(payload),
             "{\"iss\":\"https://tickets.example.test\",\"sub\":\"acct-1\","
             "\"aud\":\"cloud-saves\",\"tenant\":\"playos\",\"title\":\"bunnymark\","
             "\"iat\":%lld,\"exp\":%lld}",
             now, now + 300);
    char hb[256], pb[1024], sigb[256];
    b64url_enc((const uint8_t *)header, strlen(header), hb);
    b64url_enc((const uint8_t *)payload, strlen(payload), pb);
    char input[1400];
    snprintf(input, sizeof(input), "%s.%s", hb, pb);
    uint8_t sig[64];
    crypto_ed25519_sign(sig, secret, (const uint8_t *)input, strlen(input));
    b64url_enc(sig, sizeof(sig), sigb);
    char ticket[1800];
    snprintf(ticket, sizeof(ticket), "%s.%s", input, sigb);

    char err[64];
    if (ticket_verify(&cfg, &cache, ticket, "cloud-saves", "bunnymark", time(NULL),
                      err, sizeof(err)) != 0)
        return fail(err);
    if (ticket_verify(&cfg, &cache, ticket, "leaderboards", "bunnymark", time(NULL),
                      err, sizeof(err)) == 0)
        return fail("wrong audience accepted");
    if (ticket_verify(&cfg, &cache, ticket, "cloud-saves", "other-game", time(NULL),
                      err, sizeof(err)) == 0)
        return fail("wrong title accepted");
    if (ticket_verify(&cfg, &cache, ticket, "cloud-saves", "bunnymark",
                      time(NULL) + 1000, err, sizeof(err)) == 0)
        return fail("expired ticket accepted");

    /* Tampered payload must fail signature. */
    ticket[10] = ticket[10] == 'A' ? 'B' : 'A';
    if (ticket_verify(&cfg, &cache, ticket, "cloud-saves", "bunnymark", time(NULL),
                      err, sizeof(err)) == 0)
        return fail("tampered ticket accepted");

    char pl[512];
    if (jwt_payload_json("a.eyJ4IjoxfQ.c", pl, sizeof(pl)) != 0 ||
        strstr(pl, "\"x\":1") == NULL)
        return fail("jwt payload decode");

    /* Sprint 182: realm_access.roles lookup for account-link eligibility. */
    {
        const char *hdr = "{\"alg\":\"RS256\"}";
        char hb2[128], pb2[2048], tok2[2300];
        const char *p1 = "{\"sub\":\"a\",\"realm_access\":{\"roles\":[\"player\",\"earlybird\"]}}";
        b64url_enc((const uint8_t *)hdr, strlen(hdr), hb2);
        b64url_enc((const uint8_t *)p1, strlen(p1), pb2);
        snprintf(tok2, sizeof(tok2), "%s.%s.sig", hb2, pb2);
        if (!jwt_token_has_role(tok2, "earlybird"))
            return fail("earlybird role missed");
        if (jwt_token_has_role(tok2, "admin"))
            return fail("admin role false positive");
        if (jwt_token_has_role(tok2, "publisher"))
            return fail("publisher role false positive");

        const char *p2 = "{\"realm_access\":{\"roles\":[\"player\",\"earlybird\",\"admin\"]},\"sub\":\"b\"}";
        b64url_enc((const uint8_t *)p2, strlen(p2), pb2);
        snprintf(tok2, sizeof(tok2), "%s.%s.sig", hb2, pb2);
        if (!jwt_token_has_role(tok2, "admin"))
            return fail("admin role missed");
        if (jwt_token_has_role(tok2, "publisher"))
            return fail("publisher role false positive (p2)");

        /* A roles array outside realm_access must not count. */
        const char *p3 = "{\"other\":{\"roles\":[\"earlybird\",\"admin\"]},"
                         "\"realm_access\":{\"roles\":[\"player\"]},\"sub\":\"c\"}";
        b64url_enc((const uint8_t *)p3, strlen(p3), pb2);
        snprintf(tok2, sizeof(tok2), "%s.%s.sig", hb2, pb2);
        if (jwt_token_has_role(tok2, "earlybird") || jwt_token_has_role(tok2, "admin"))
            return fail("non-realm_access roles counted");
        if (!jwt_token_has_role(tok2, "player"))
            return fail("realm_access player missed");

        /* No realm_access, malformed token: no roles. */
        const char *p4 = "{\"sub\":\"d\"}";
        b64url_enc((const uint8_t *)p4, strlen(p4), pb2);
        snprintf(tok2, sizeof(tok2), "%s.%s.sig", hb2, pb2);
        if (jwt_token_has_role(tok2, "earlybird"))
            return fail("role found without realm_access");
        if (jwt_token_has_role("not-a-token", "earlybird"))
            return fail("malformed token matched a role");
        if (jwt_token_has_role(NULL, "earlybird") || jwt_token_has_role(tok2, NULL))
            return fail("null args matched a role");
    }

    puts("test_jwt: OK");
    return 0;
}
