/* SPDX-License-Identifier: MIT */
#include "daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSMN_PARENT_LINKS
#include "jsmn.h"

#define MAX_TOKENS 1024

static int parse_tokens(const char *json, size_t len, jsmntok_t *toks,
                        int *count)
{
    jsmn_parser p;
    jsmn_init(&p);
    int n = jsmn_parse(&p, json, len, toks, MAX_TOKENS);
    if (n < 0 || n == 0) return -1;
    *count = n;
    return 0;
}

static int tok_eq(const char *json, const jsmntok_t *t, const char *s)
{
    size_t n = (size_t)(t->end - t->start);
    return n == strlen(s) && memcmp(json + t->start, s, n) == 0;
}

static int find_top(const char *json, size_t len, const char *key,
                    jsmntok_t *toks, int *idx_out, int *ntok_out)
{
    int n = 0;
    if (parse_tokens(json, len, toks, &n) < 0) return -1;
    for (int i = 0; i < n - 1; i++) {
        if (toks[i].type == JSMN_STRING && toks[i].size == 1 &&
            toks[i].parent == 0 && tok_eq(json, &toks[i], key)) {
            int v = i + 1;
            if (toks[v].parent != i) continue;
            *idx_out = v;
            *ntok_out = n;
            return 0;
        }
    }
    return -1;
}

int json_unescape(const char *in, size_t inlen, char *out, size_t outsz)
{
    size_t o = 0;
    for (size_t i = 0; i < inlen && o + 1 < outsz; i++) {
        char c = in[i];
        if (c != '\\') {
            out[o++] = c;
            continue;
        }
        if (++i >= inlen) break;
        c = in[i];
        switch (c) {
        case '"': out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; break;
        case '/': out[o++] = '/'; break;
        case 'b': out[o++] = '\b'; break;
        case 'f': out[o++] = '\f'; break;
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            if (i + 4 >= inlen) break;
            unsigned v = 0;
            int ok = 1;
            for (int k = 1; k <= 4; k++) {
                char h = in[i + k];
                v <<= 4;
                if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                else ok = 0;
            }
            if (!ok) break;
            i += 4;
            if (v < 0x80) {
                if (o + 1 < outsz) out[o++] = (char)v;
            } else if (v < 0x800) {
                if (o + 2 < outsz) {
                    out[o++] = (char)(0xC0 | (v >> 6));
                    out[o++] = (char)(0x80 | (v & 0x3F));
                }
            } else {
                if (o + 3 < outsz) {
                    out[o++] = (char)(0xE0 | (v >> 12));
                    out[o++] = (char)(0x80 | ((v >> 6) & 0x3F));
                    out[o++] = (char)(0x80 | (v & 0x3F));
                }
            }
            break;
        }
        default:
            if (o + 1 < outsz) out[o++] = c;
            break;
        }
    }
    out[o] = '\0';
    return (int)o;
}

int json_escape(const char *in, char *out, size_t outsz)
{
    size_t o = 0;
    for (size_t i = 0; in && in[i]; i++) {
        unsigned char c = (unsigned char)in[i];
        const char *esc = NULL;
        char buf[8];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 0x20) {
            snprintf(buf, sizeof(buf), "\\u%04x", c);
            esc = buf;
        }
        if (esc) {
            size_t n = strlen(esc);
            if (o + n + 1 >= outsz) return -1;
            memcpy(out + o, esc, n);
            o += n;
        } else {
            if (o + 2 >= outsz) return -1;
            out[o++] = (char)c;
        }
    }
    if (o >= outsz) return -1;
    out[o] = '\0';
    return (int)o;
}

int json_get_escaped(const char *json, size_t len, const char *key,
                     char *out, size_t outsz)
{
    jsmntok_t toks[MAX_TOKENS];
    int idx = 0, n = 0;
    if (find_top(json, len, key, toks, &idx, &n) < 0) return -1;
    if (toks[idx].type != JSMN_STRING) return -1;
    const char *raw = json + toks[idx].start;
    size_t rawlen = (size_t)(toks[idx].end - toks[idx].start);
    return json_unescape(raw, rawlen, out, outsz) >= 0 ? 0 : -1;
}

int json_get_string(const char *json, size_t len, const char *key,
                    char *out, size_t outsz)
{
    return json_get_escaped(json, len, key, out, outsz);
}

int json_get_int(const char *json, size_t len, const char *key,
                 long long *out)
{
    jsmntok_t toks[MAX_TOKENS];
    int idx = 0, n = 0;
    if (find_top(json, len, key, toks, &idx, &n) < 0) return -1;
    if (toks[idx].type != JSMN_PRIMITIVE) return -1;
    char buf[64];
    size_t l = (size_t)(toks[idx].end - toks[idx].start);
    if (l >= sizeof(buf)) return -1;
    memcpy(buf, json + toks[idx].start, l);
    buf[l] = '\0';
    char *end = NULL;
    long long v = strtoll(buf, &end, 10);
    if (!end || *end) return -1;
    *out = v;
    return 0;
}

int json_get_bool(const char *json, size_t len, const char *key, int *out)
{
    jsmntok_t toks[MAX_TOKENS];
    int idx = 0, n = 0;
    if (find_top(json, len, key, toks, &idx, &n) < 0) return -1;
    if (toks[idx].type != JSMN_PRIMITIVE) return -1;
    size_t l = (size_t)(toks[idx].end - toks[idx].start);
    if (l == 4 && memcmp(json + toks[idx].start, "true", 4) == 0) {
        *out = 1;
        return 0;
    }
    if (l == 5 && memcmp(json + toks[idx].start, "false", 5) == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

int json_get_nested_string(const char *json, size_t len, const char *key,
                           char *out, size_t outsz)
{
    /* Used for simple nested objects; find the first key anywhere. */
    jsmntok_t toks[MAX_TOKENS];
    int n = 0;
    if (parse_tokens(json, len, toks, &n) < 0) return -1;
    for (int i = 0; i < n - 1; i++) {
        if (toks[i].type == JSMN_STRING && tok_eq(json, &toks[i], key) &&
            toks[i + 1].type == JSMN_STRING) {
            return json_unescape(json + toks[i + 1].start,
                                 (size_t)(toks[i + 1].end - toks[i + 1].start),
                                 out, outsz) >= 0 ? 0 : -1;
        }
    }
    return -1;
}

int json_extract_array_key_strings(const char *json, size_t len,
                                   const char *array_key, const char *key,
                                   char *out, size_t outsz)
{
    /* Minimal helper: scans for "key":"value" occurrences. */
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    (void)array_key;
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p = strchr(p + strlen(needle), ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"' || (size_t)(json + len - p) < 2) return -1;
    p++;
    const char *e = p;
    while (*e && *e != '"' && (size_t)(e - json) < len) e++;
    if (*e != '"') return -1;
    return json_unescape(p, (size_t)(e - p), out, outsz) >= 0 ? 0 : -1;
}
