/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "daemon.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct write_ctx {
    char *buf;
    size_t len;
    size_t cap;
};

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct write_ctx *w = userdata;
    size_t n = size * nmemb;
    if (w->len + n + 1 > w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 4096;
        while (cap < w->len + n + 1) cap *= 2;
        char *nb = realloc(w->buf, cap);
        if (!nb) return 0;
        w->buf = nb;
        w->cap = cap;
    }
    memcpy(w->buf + w->len, ptr, n);
    w->len += n;
    w->buf[w->len] = '\0';
    return n;
}

void http_resp_free(struct http_resp *r)
{
    if (!r) return;
    free(r->body);
    r->body = NULL;
    r->len = 0;
}

char *http_urlencode(const char *s)
{
    if (!s) s = "";
    CURL *h = curl_easy_init();
    if (!h) return NULL;
    char *enc = curl_easy_escape(h, s, (int)strlen(s));
    curl_easy_cleanup(h);
    if (!enc) return NULL;
    char *copy = strdup(enc);
    curl_free(enc);
    return copy;
}

int http_request(const struct account_config *cfg, const char *method,
                 const char *url, const char *content_type, const char *body,
                 const char *bearer, long timeout_ms, struct http_resp *out)
{
    memset(out, 0, sizeof(*out));
    CURL *h = curl_easy_init();
    if (!h) return -1;
    struct write_ctx w = {0};
    struct curl_slist *headers = NULL;
    char hdr_auth[P25_MAX_TOKEN + 32];
    char hdr_ct[128];

    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms < 5000 ? timeout_ms : 5000L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(h, CURLOPT_USERAGENT, "playos-account/1");
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &w);
    if (cfg->ca_bundle[0] && stat(cfg->ca_bundle, &(struct stat){0}) == 0)
        curl_easy_setopt(h, CURLOPT_CAINFO, cfg->ca_bundle);
    if (content_type) {
        snprintf(hdr_ct, sizeof(hdr_ct), "Content-Type: %s", content_type);
        headers = curl_slist_append(headers, hdr_ct);
    }
    if (bearer && bearer[0]) {
        snprintf(hdr_auth, sizeof(hdr_auth), "Authorization: Bearer %s", bearer);
        headers = curl_slist_append(headers, hdr_auth);
    }
    if (headers) curl_easy_setopt(h, CURLOPT_HTTPHEADER, headers);
    if (body) {
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, (long)strlen(body));
    }
    if (strcmp(method, "POST") == 0)
        curl_easy_setopt(h, CURLOPT_POST, 1L);
    else if (strcmp(method, "GET") != 0)
        curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, method);

    CURLcode rc = curl_easy_perform(h);
    long status = 0;
    if (rc == CURLE_OK) curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
    out->curl_code = (int)rc;
    out->status = status;
    out->body = w.buf ? w.buf : strdup("");
    out->len = w.len;
    if (headers) curl_slist_free_all(headers);
    curl_easy_cleanup(h);
    return (rc == CURLE_OK) ? 0 : -1;
}

int http_post_form(const struct account_config *cfg, const char *url,
                   const char *form_body, long timeout_ms,
                   struct http_resp *out)
{
    return http_request(cfg, "POST", url, "application/x-www-form-urlencoded",
                        form_body, NULL, timeout_ms, out);
}

int http_get(const struct account_config *cfg, const char *url,
             const char *bearer, long timeout_ms, struct http_resp *out)
{
    return http_request(cfg, "GET", url, NULL, NULL, bearer, timeout_ms, out);
}

int http_post_json(const struct account_config *cfg, const char *url,
                   const char *bearer, const char *json_body,
                   long timeout_ms, struct http_resp *out)
{
    return http_request(cfg, "POST", url, "application/json", json_body,
                        bearer, timeout_ms, out);
}
