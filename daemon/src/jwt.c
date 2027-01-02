/* SPDX-License-Identifier: MIT */
#include "daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "monocypher-ed25519.h"

#define JSMN_PARENT_LINKS
#define JSMN_HEADER
#include "jsmn.h"

static int b64val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

int b64url_decode(const char *in, size_t inlen, uint8_t *out,
                  size_t outsz, size_t *outlen)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        if (in[i] == '=') break;
        int v = b64val(in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outsz) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    if (outlen) *outlen = o;
    return 0;
}

int jwt_payload_json(const char *token, char *out, size_t outsz)
{
    const char *p1 = strchr(token, '.');
    if (!p1) return -1;
    const char *p2 = strchr(p1 + 1, '.');
    if (!p2) return -1;
    size_t len = (size_t)(p2 - (p1 + 1));
    uint8_t *tmp = malloc(len + 4);
    if (!tmp) return -1;
    size_t olen = 0;
    if (b64url_decode(p1 + 1, len, tmp, len + 4, &olen) < 0 ||
        olen >= outsz) {
        free(tmp);
        return -1;
    }
    memcpy(out, tmp, olen);
    out[olen] = '\0';
    free(tmp);
    return 0;
}

static int tok_eq(const char *json, const jsmntok_t *t, const char *s)
{
    size_t n = (size_t)(t->end - t->start);
    return n == strlen(s) && memcmp(json + t->start, s, n) == 0;
}

/* Sprint 182: role lookup for account-link eligibility. Reads realm_access.roles
 * from a decoded JWT payload (jsmn, same parser style as the claim checks). */
static int jwt_payload_has_role(const char *payload, const char *role)
{
    if (!payload || !role || !role[0]) return 0;
    enum { JWT_ROLE_TOKENS = 512 };
    jsmntok_t *toks = malloc(sizeof(*toks) * JWT_ROLE_TOKENS);
    if (!toks) return 0;
    jsmn_parser p;
    jsmn_init(&p);
    int n = jsmn_parse(&p, payload, strlen(payload), toks, JWT_ROLE_TOKENS);
    int found = 0;
    if (n > 0) {
        for (int i = 0; i < n && !found; i++) {
            if (toks[i].type != JSMN_STRING || !tok_eq(payload, &toks[i], "roles"))
                continue;
            if (toks[i].parent < 0) continue;
            int obj = toks[i].parent;
            if (toks[obj].type != JSMN_OBJECT || obj == 0 || toks[obj].parent < 0)
                continue;
            int key = toks[obj].parent;
            if (toks[key].type != JSMN_STRING ||
                !tok_eq(payload, &toks[key], "realm_access"))
                continue;
            if (i + 1 >= n || toks[i + 1].type != JSMN_ARRAY) continue;
            int arr = i + 1;
            for (int j = arr + 1; j < n && toks[j].parent == arr; j++) {
                if (toks[j].type == JSMN_STRING && tok_eq(payload, &toks[j], role)) {
                    found = 1;
                    break;
                }
            }
        }
    }
    free(toks);
    return found;
}

int jwt_token_has_role(const char *token, const char *role)
{
    if (!token || !token[0] || !role || !role[0]) return 0;
    char payload[8192];
    if (jwt_payload_json(token, payload, sizeof(payload)) < 0) return 0;
    return jwt_payload_has_role(payload, role);
}

const uint8_t *jwks_find(const struct jwks_cache *cache, const char *kid)
{
    for (int i = 0; i < cache->count; i++) {
        if (strcmp(cache->keys[i].kid, kid) == 0)
            return cache->keys[i].pub;
    }
    return NULL;
}

int jwks_fetch(const struct account_config *cfg, struct jwks_cache *cache,
               int force_refresh)
{
    time_t now = time(NULL);
    if (!force_refresh && cache->loaded &&
        now - cache->fetched < 24 * 3600 && cache->count > 0)
        return 0;
    char url[640];
    snprintf(url, sizeof(url), "%s/api/v1/.well-known/jwks.json",
             cfg->universe_url);
    struct http_resp r;
    if (http_get(cfg, url, NULL, 5000, &r) != 0 || r.status != 200) {
        http_resp_free(&r);
        return -1;
    }
    jsmntok_t toks[512];
    jsmn_parser p;
    jsmn_init(&p);
    int n = jsmn_parse(&p, r.body ? r.body : "", r.len, toks, 512);
    if (n < 0) {
        http_resp_free(&r);
        return -1;
    }
    struct jwks_cache fresh;
    memset(&fresh, 0, sizeof(fresh));
    const char *js = r.body;
    for (int i = 0; i < n - 1; i++) {
        if (toks[i].type == JSMN_STRING && tok_eq(js, &toks[i], "kty")) {
            /* Locate enclosing object by walking backwards to the nearest '{'. */
            int obj_start = i;
            while (obj_start > 0 && toks[obj_start].parent >= 0 &&
                   toks[obj_start].parent != 0)
                obj_start = toks[obj_start].parent;
            int obj = toks[obj_start].parent >= 0 ? toks[obj_start].parent : 0;
            (void)obj;
        }
    }
    /* Simpler: iterate objects in the keys array (token 0 object, "keys" array). */
    struct jwks_key *cur = NULL;
    for (int i = 0; i < n; i++) {
        if (toks[i].type == JSMN_OBJECT && toks[i].parent >= 0 &&
            toks[toks[i].parent].type == JSMN_ARRAY) {
            if (fresh.count >= P25_MAX_JWKS_KEYS) break;
            cur = &fresh.keys[fresh.count++];
            memset(cur, 0, sizeof(*cur));
        }
        if (!cur || toks[i].type != JSMN_STRING || i + 1 >= n) continue;
        if (tok_eq(js, &toks[i], "kid") && toks[i + 1].type == JSMN_STRING) {
            size_t l = (size_t)(toks[i + 1].end - toks[i + 1].start);
            if (l >= sizeof(cur->kid)) l = sizeof(cur->kid) - 1;
            memcpy(cur->kid, js + toks[i + 1].start, l);
            cur->kid[l] = '\0';
        } else if (tok_eq(js, &toks[i], "x") && toks[i + 1].type == JSMN_STRING) {
            const char *xs = js + toks[i + 1].start;
            size_t xl = (size_t)(toks[i + 1].end - toks[i + 1].start);
            size_t dl = 0;
            if (b64url_decode(xs, xl, cur->pub, sizeof(cur->pub), &dl) < 0 ||
                dl != 32)
                cur->kid[0] = '\0';
        }
    }
    /* Drop entries without kid/public key. */
    int outn = 0;
    for (int i = 0; i < fresh.count; i++) {
        if (fresh.keys[i].kid[0])
            fresh.keys[outn++] = fresh.keys[i];
    }
    fresh.count = outn;
    fresh.loaded = 1;
    fresh.fetched = now;
    http_resp_free(&r);
    if (fresh.count == 0) return -1;
    *cache = fresh;
    return 0;
}

static int find_claim_after(const char *js, jsmntok_t *toks, int n,
                            const char *key, int *val_idx)
{
    for (int i = 0; i < n - 1; i++) {
        if (toks[i].type == JSMN_STRING && tok_eq(js, &toks[i], key)) {
            *val_idx = i + 1;
            return 0;
        }
    }
    return -1;
}

int ticket_verify(const struct account_config *cfg, struct jwks_cache *cache,
                  const char *ticket, const char *service, const char *title,
                  time_t now, char *err, size_t errsz)
{
    if (strlen(ticket) >= P25_MAX_TICKET) {
        snprintf(err, errsz, "ticket too long");
        return -1;
    }
    const char *p1 = strchr(ticket, '.');
    if (!p1) { snprintf(err, errsz, "malformed"); return -1; }
    const char *p2 = strchr(p1 + 1, '.');
    if (!p2) { snprintf(err, errsz, "malformed"); return -1; }
    size_t hlen = (size_t)(p1 - ticket);
    size_t plen = (size_t)(p2 - (p1 + 1));
    size_t slen = strlen(p2 + 1);
    uint8_t *hb = malloc(hlen + 4);
    uint8_t *pb = malloc(plen + 4);
    uint8_t sig[64];
    if (!hb || !pb) { free(hb); free(pb); return -1; }
    size_t hlen_d = 0, plen_d = 0, slen_d = 0;
    if (b64url_decode(ticket, hlen, hb, hlen + 4, &hlen_d) < 0 ||
        b64url_decode(p1 + 1, plen, pb, plen + 4, &plen_d) < 0 ||
        b64url_decode(p2 + 1, slen, sig, sizeof(sig), &slen_d) < 0 ||
        slen_d != 64) {
        snprintf(err, errsz, "bad encoding");
        free(hb); free(pb);
        return -1;
    }
    hb[hlen_d] = '\0';
    pb[plen_d] = '\0';

    char alg[16];
    char kid[64];
    if (json_get_string((const char *)hb, hlen_d, "alg", alg, sizeof(alg)) < 0 ||
        strcmp(alg, "EdDSA") != 0 ||
        json_get_string((const char *)hb, hlen_d, "kid", kid, sizeof(kid)) < 0) {
        snprintf(err, errsz, "bad header");
        free(hb); free(pb);
        return -1;
    }
    const uint8_t *pub = jwks_find(cache, kid);
    if (!pub) {
        if (jwks_fetch(cfg, cache, 1) < 0) {
            snprintf(err, errsz, "jwks unavailable");
            free(hb); free(pb);
            return -1;
        }
        pub = jwks_find(cache, kid);
    }
    if (!pub) {
        snprintf(err, errsz, "unknown kid");
        free(hb); free(pb);
        return -1;
    }
    size_t msg_len = (size_t)(p2 - ticket);
    if (crypto_ed25519_check(sig, pub, (const uint8_t *)ticket, msg_len) != 0) {
        snprintf(err, errsz, "bad signature");
        free(hb); free(pb);
        return -1;
    }

    const char *js = (const char *)pb;
    jsmntok_t toks[128];
    jsmn_parser p;
    jsmn_init(&p);
    int n = jsmn_parse(&p, js, plen_d, toks, 128);
    if (n <= 0) {
        snprintf(err, errsz, "bad claims");
        free(hb); free(pb);
        return -1;
    }
    int vi = 0;
    long long exp = 0;
    if (find_claim_after(js, toks, n, "exp", &vi) < 0 ||
        toks[vi].type != JSMN_PRIMITIVE) {
        snprintf(err, errsz, "missing exp");
        free(hb); free(pb);
        return -1;
    }
    {
        char nb[32];
        size_t l = (size_t)(toks[vi].end - toks[vi].start);
        if (l >= sizeof(nb)) l = sizeof(nb) - 1;
        memcpy(nb, js + toks[vi].start, l);
        nb[l] = '\0';
        exp = strtoll(nb, NULL, 10);
    }
    if (now > exp + 60) {
        snprintf(err, errsz, "expired");
        free(hb); free(pb);
        return -1;
    }
    char v[128];
    if (json_get_string(js, plen_d, "iss", v, sizeof(v)) < 0 ||
        strcmp(v, cfg->universe_url) != 0) {
        snprintf(err, errsz, "issuer mismatch");
        free(hb); free(pb);
        return -1;
    }
    if (json_get_string(js, plen_d, "tenant", v, sizeof(v)) < 0 ||
        strcmp(v, cfg->tenant) != 0) {
        snprintf(err, errsz, "tenant mismatch");
        free(hb); free(pb);
        return -1;
    }
    if (json_get_string(js, plen_d, "aud", v, sizeof(v)) < 0 ||
        strcmp(v, service) != 0) {
        snprintf(err, errsz, "audience mismatch");
        free(hb); free(pb);
        return -1;
    }
    if (json_get_string(js, plen_d, "title", v, sizeof(v)) < 0 ||
        strcmp(v, title) != 0) {
        snprintf(err, errsz, "title mismatch");
        free(hb); free(pb);
        return -1;
    }
    free(hb);
    free(pb);
    return 0;
}
