// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type marketCallRecord struct {
	Method      string
	Path        string
	Auth        string
	ContentType string
	Accept      string
	Body        string
}

func newMarketplaceSession(t *testing.T, mktURL string, roles []string, mutate func(*Config)) (*Server, *httptest.Server, *http.Cookie, *mockOIDC) {
	t.Helper()
	srv, m, ts := newTestServerWith(t, func(c *Config) {
		c.MarketplaceURL = mktURL
		if mutate != nil {
			mutate(c)
		}
	})
	m.mu.Lock()
	m.roles = append([]string{}, roles...)
	m.mu.Unlock()
	cookie := loginForTest(t, m, ts, "/publisher")
	return srv, ts, cookie, m
}

func marketRequest(t *testing.T, ts *httptest.Server, cookie *http.Cookie, method, path, origin, contentType string, body []byte) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

func fakeMarketplace(t *testing.T, record func(marketCallRecord)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		rec := marketCallRecord{
			Method: r.Method, Path: r.URL.RequestURI(), Auth: r.Header.Get("Authorization"),
			ContentType: r.Header.Get("Content-Type"), Accept: r.Header.Get("Accept"), Body: string(data),
		}
		if record != nil {
			record(rec)
		}
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		switch {
		case path == "/api/v1/marketplace/packages" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"packages":[{"app_id":"com.example.a","version":"1.0.0","status":"draft","channels":[]}]}`))
		case path == "/api/v1/marketplace/packages" && r.Method == http.MethodPost:
			switch {
			case strings.Contains(rec.Body, "CONFLICT"):
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"package_conflict","message":"different bytes"}}`))
			case strings.Contains(rec.Body, "BADPKG"):
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"invalid_signature","message":"unknown signing key"}}`))
			case strings.Contains(rec.Body, "DUP"):
				_, _ = w.Write([]byte(`{"ok":true,"duplicate":true,"app_id":"com.example.a","version":"1.0.0"}`))
			default:
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"ok":true,"duplicate":false,"app_id":"com.example.a","version":"1.0.0","status":"draft"}`))
			}
		case strings.HasSuffix(path, "/publish"):
			_, _ = w.Write([]byte(`{"ok":true,"status":"published","channel":"prod"}`))
		case strings.HasSuffix(path, "/unpublish"):
			_, _ = w.Write([]byte(`{"ok":true,"status":"unpublished"}`))
		case strings.HasSuffix(path, "/channels"):
			_, _ = w.Write([]byte(`{"ok":true,"channels":["prod"]}`))
		case strings.HasPrefix(path, "/api/v1/marketplace/packages/") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"package":{"app_id":"com.example.a","version":"1.0.0","status":"draft"}}`))
		case strings.HasSuffix(path, "/metadata") && r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"ok":true,"package":{"app_id":"com.example.a","version":"1.0.0"}}`))
		case strings.HasSuffix(path, "/meta") && r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"ok":true,"app_id":"com.example.a","metadata":{"license":"MIT"}}`))
		case strings.HasPrefix(path, "/api/v1/marketplace/apps/") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"app_id":"com.example.a","metadata":{"publisher":"Pub"},"versions":[]}`))
		case path == "/api/v1/marketplace/admin/audit":
			_, _ = w.Write([]byte(`{"ok":true,"events":[{"id":1,"kind":"app_metadata_update"}]}`))
		case path == "/api/v1/marketplace/admin/featured" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"items":[{"app_id":"com.example.a","position":0,"blurb":"pick"}]}`))
		case strings.Contains(path, "/media/") && r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"ok":true,"app_id":"com.example.a","name":"shot-1.png","url":"https://store.playos.dev/media/com.example.a/shot-1.png","content_type":"image/png","size":4,"width":16,"height":16,"sha256":"abc"}`))
		case strings.Contains(path, "/media/") && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"ok":true,"app_id":"com.example.a","name":"shot-1.png","removed":true}`))
		case path == "/api/v1/marketplace/admin/featured" && r.Method == http.MethodPut:
			if strings.Contains(rec.Body, "BAD") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"invalid_request","message":"app is not published: BAD"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"items":[{"app_id":"com.example.a","position":0,"blurb":"pick"}]}`))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestPublisherMarketplaceRoleAndConfigGuards(t *testing.T) {
	var mu sync.Mutex
	var calls []marketCallRecord
	mkt := fakeMarketplace(t, func(rec marketCallRecord) {
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
	})

	// Player-only session: publisher routes are 403 and never reach the marketplace.
	_, ts, playerCookie, _ := newMarketplaceSession(t, mkt.URL, []string{"player"}, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/publisher/api/marketplace/packages"},
		{http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/publish"},
		{http.MethodPut, "/publisher/api/marketplace/packages/com.example.a/1.0.0/metadata"},
		{http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/meta"},
		{http.MethodGet, "/publisher/api/marketplace/admin/audit"},
	} {
		resp, data := marketRequest(t, ts, playerCookie, tc.method, tc.path, "http://example.test", "application/json", []byte("{}"))
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(data), "forbidden_publisher") {
			t.Fatalf("%s %s status=%d body=%s", tc.method, tc.path, resp.StatusCode, data)
		}
	}
	mu.Lock()
	if len(calls) != 0 {
		t.Fatalf("player-only requests reached marketplace: %+v", calls)
	}
	mu.Unlock()

	// Unauthenticated: 401 auth_required.
	_, tsNoAuth, _, _ := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, nil)
	resp, data := marketRequest(t, tsNoAuth, nil, http.MethodGet, "/publisher/api/marketplace/packages", "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), "auth_required") {
		t.Fatalf("unauthenticated status=%d body=%s", resp.StatusCode, data)
	}

	// Missing marketplace URL: 503 unsupported (console shows a clear state).
	_, tsNoMkt, pubCookie, _ := newMarketplaceSession(t, "", []string{"player", "publisher"}, nil)
	resp, data = marketRequest(t, tsNoMkt, pubCookie, http.MethodGet, "/publisher/api/marketplace/packages", "", "", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(data), "unsupported") {
		t.Fatalf("missing marketplace status=%d body=%s", resp.StatusCode, data)
	}
}

func TestPublisherMarketplaceProxyAndCSRF(t *testing.T) {
	var mu sync.Mutex
	var calls []marketCallRecord
	mkt := fakeMarketplace(t, func(rec marketCallRecord) {
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
	})
	_, ts, cookie, _ := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, nil)
	last := func() marketCallRecord {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			t.Fatal("marketplace was not called")
		}
		return calls[len(calls)-1]
	}
	countCalls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}

	// List with status filter.
	resp, data := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/packages?status=published", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"com.example.a"`) {
		t.Fatalf("packages list status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Method != http.MethodGet || rec.Path != "/api/v1/marketplace/packages?status=published" ||
		rec.Auth != "Bearer access" || rec.Accept != "application/json" {
		t.Fatalf("packages list upstream=%+v", rec)
	}
	if strings.Contains(string(data), "Bearer") || strings.Contains(string(data), "access") && strings.Contains(string(data), "Bearer ") {
		t.Fatalf("response leaked a token: %s", data)
	}
	if resp, _ := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/packages?status=bogus", "", "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad status filter status=%d", resp.StatusCode)
	}

	// Path segment validation happens before any upstream call.
	before := countCalls()
	for _, bad := range []string{
		"/publisher/api/marketplace/packages/-bad/1.0.0",
		"/publisher/api/marketplace/packages/com.example.a/..bad",
		"/publisher/api/marketplace/apps/-bad",
	} {
		if resp, body := marketRequest(t, ts, cookie, http.MethodGet, bad, "", "", nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid path %s status=%d body=%s", bad, resp.StatusCode, body)
		}
	}
	if resp, body := marketRequest(t, ts, cookie, http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/channels/prod2/publish", "http://example.test", "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid channel status=%d body=%s", resp.StatusCode, body)
	}
	// Wrong method on a known API route answers JSON 405, not the HTML page.
	if resp, body := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/packages/com.example.a/1.0.0/publish", "", "", nil); resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(string(body), "method_not_allowed") {
		t.Fatalf("wrong method status=%d body=%s", resp.StatusCode, body)
	}
	if resp, body := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/nope", "", "", nil); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "not_found") {
		t.Fatalf("unknown API path status=%d body=%s", resp.StatusCode, body)
	}
	if countCalls() != before {
		t.Fatalf("invalid path reached marketplace")
	}

	// Publish/unpublish (legacy prod) + channels actions.
	for _, tc := range []struct{ method, path, wantUpstream string }{
		{http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/publish", "/api/v1/marketplace/packages/com.example.a/1.0.0/publish"},
		{http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/unpublish", "/api/v1/marketplace/packages/com.example.a/1.0.0/unpublish"},
		{http.MethodGet, "/publisher/api/marketplace/packages/com.example.a/1.0.0/channels", "/api/v1/marketplace/packages/com.example.a/1.0.0/channels"},
		{http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/channels/beta/publish", "/api/v1/marketplace/packages/com.example.a/1.0.0/channels/beta/publish"},
		{http.MethodPost, "/publisher/api/marketplace/packages/com.example.a/1.0.0/channels/beta/unpublish", "/api/v1/marketplace/packages/com.example.a/1.0.0/channels/beta/unpublish"},
		{http.MethodGet, "/publisher/api/marketplace/packages/com.example.a/1.0.0", "/api/v1/marketplace/packages/com.example.a/1.0.0"},
		{http.MethodGet, "/publisher/api/marketplace/apps/com.example.a", "/api/v1/marketplace/apps/com.example.a"},
	} {
		resp, data := marketRequest(t, ts, cookie, tc.method, tc.path, "http://example.test", "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s status=%d body=%s", tc.method, tc.path, resp.StatusCode, data)
		}
		if rec := last(); rec.Method != tc.method || rec.Path != tc.wantUpstream || rec.Auth != "Bearer access" {
			t.Fatalf("%s %s upstream=%+v", tc.method, tc.path, rec)
		}
	}

	// Metadata PUT forwards the JSON body; wrong content type is rejected locally.
	metaBody := []byte(`{"release_notes":"notes","categories":["arcade"]}`)
	resp, data = marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/packages/com.example.a/1.0.0/metadata", "http://example.test", "application/json", metaBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata put status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Method != http.MethodPut || rec.Body != string(metaBody) || !strings.Contains(rec.ContentType, "application/json") {
		t.Fatalf("metadata upstream=%+v", rec)
	}
	before = countCalls()
	if resp, _ := marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/packages/com.example.a/1.0.0/metadata", "http://example.test", "text/plain", metaBody); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("metadata wrong content-type status=%d", resp.StatusCode)
	}
	if countCalls() != before {
		t.Fatalf("wrong content-type reached marketplace")
	}

	// App-level metadata PUT (S145 endpoint) forwards the body.
	appMeta := []byte(`{"publisher":"PlayOS Team","categories":["game","sdk-sample"],"long_description":"long","license":"MIT"}`)
	resp, data = marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/meta", "http://example.test", "application/json", appMeta)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("app meta put status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Method != http.MethodPut || rec.Path != "/api/v1/marketplace/apps/com.example.a/meta" || rec.Body != string(appMeta) {
		t.Fatalf("app meta upstream=%+v", rec)
	}

	// Cross-origin writes are rejected before the marketplace.
	before = countCalls()
	for _, tc := range []struct{ origin, sfs string }{
		{"https://evil.test", ""},
		{"", "cross-site"},
	} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/publisher/api/marketplace/packages/com.example.a/1.0.0/publish", nil)
		req.AddCookie(cookie)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.sfs != "" {
			req.Header.Set("Sec-Fetch-Site", tc.sfs)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf origin=%q sfs=%q status=%d", tc.origin, tc.sfs, resp.StatusCode)
		}
	}
	if countCalls() != before {
		t.Fatalf("cross-origin write reached marketplace")
	}

	// Admin-only audit route.
	if resp, _ := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/admin/audit", "", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher audit status=%d", resp.StatusCode)
	}
	_, adminTS, adminCookie, _ := newMarketplaceSession(t, mkt.URL, []string{"admin"}, nil)
	resp, data = marketRequest(t, adminTS, adminCookie, http.MethodGet,
		"/publisher/api/marketplace/admin/audit?kind=app_metadata_update&actor_sub=pub-a&limit=5&offset=1&app_id=com.example.a", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "app_metadata_update") {
		t.Fatalf("admin audit status=%d body=%s", resp.StatusCode, data)
	}
	rec := last()
	if rec.Method != http.MethodGet || !strings.HasPrefix(rec.Path, "/api/v1/marketplace/admin/audit?") ||
		!strings.Contains(rec.Path, "kind=app_metadata_update") || !strings.Contains(rec.Path, "offset=1") ||
		!strings.Contains(rec.Path, "actor_sub=pub-a") {
		t.Fatalf("audit upstream=%+v", rec)
	}
	if resp, _ := marketRequest(t, adminTS, adminCookie, http.MethodGet, "/publisher/api/marketplace/admin/audit?kind=bogus", "", "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("audit invalid kind status=%d", resp.StatusCode)
	}
	// Admin session can also use publisher routes.
	if resp, data := marketRequest(t, adminTS, adminCookie, http.MethodGet, "/publisher/api/marketplace/packages", "", "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin packages status=%d body=%s", resp.StatusCode, data)
	}
}

func TestPublisherMarketplaceUploadStreaming(t *testing.T) {
	var mu sync.Mutex
	var calls []marketCallRecord
	mkt := fakeMarketplace(t, func(rec marketCallRecord) {
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
	})
	_, ts, cookie, m := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, nil)

	multipartBody := func(content string) ([]byte, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", "game.gpk")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return buf.Bytes(), mw.FormDataContentType()
	}
	last := func() marketCallRecord {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			t.Fatal("marketplace was not called")
		}
		return calls[len(calls)-1]
	}

	body, ct := multipartBody("GPK1-sample-content")
	resp, data := marketRequest(t, ts, cookie, http.MethodPost, "/publisher/api/marketplace/packages", "http://example.test", ct, body)
	if resp.StatusCode != http.StatusCreated || !strings.Contains(string(data), `"status":"draft"`) {
		t.Fatalf("upload status=%d body=%s", resp.StatusCode, data)
	}
	rec := last()
	if rec.Method != http.MethodPost || rec.Path != "/api/v1/marketplace/packages" || rec.Auth != "Bearer access" ||
		!strings.HasPrefix(rec.ContentType, "multipart/form-data") || rec.Body != string(body) {
		t.Fatalf("upload upstream=%+v", rec)
	}

	// Duplicate / conflict / verification-failure statuses and bodies pass through unchanged.
	for _, tc := range []struct {
		content    string
		wantStatus int
		wantCode   string
	}{
		{"DUP", http.StatusOK, "duplicate"},
		{"CONFLICT", http.StatusConflict, "package_conflict"},
		{"BADPKG", http.StatusUnprocessableEntity, "invalid_signature"},
	} {
		body, ct := multipartBody(tc.content)
		resp, data := marketRequest(t, ts, cookie, http.MethodPost, "/publisher/api/marketplace/packages", "http://example.test", ct, body)
		if resp.StatusCode != tc.wantStatus || !strings.Contains(string(data), tc.wantCode) {
			t.Fatalf("upload %s status=%d body=%s want %d %s", tc.content, resp.StatusCode, data, tc.wantStatus, tc.wantCode)
		}
	}

	// Non-multipart uploads are rejected locally.
	mu.Lock()
	before := len(calls)
	mu.Unlock()
	if resp, _ := marketRequest(t, ts, cookie, http.MethodPost, "/publisher/api/marketplace/packages", "http://example.test", "application/json", []byte(`{}`)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-multipart upload status=%d", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != before {
		t.Fatalf("non-multipart upload reached marketplace")
	}
	mu.Unlock()

	// Size cap: a body beyond MaxUploadBytes (+2 MiB multipart headroom) is rejected with 413.
	_, smallTS, smallCookie, _ := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, func(c *Config) {
		c.MaxUploadBytes = 1024
	})
	big := make([]byte, 3*1024*1024)
	for i := range big {
		big[i] = 'x'
	}
	bigBody, bigCT := multipartBody(string(big))
	resp, data = marketRequest(t, smallTS, smallCookie, http.MethodPost, "/publisher/api/marketplace/packages", "http://example.test", bigCT, bigBody)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(data), "payload_too_large") {
		t.Fatalf("oversize upload status=%d body=%s", resp.StatusCode, data)
	}

	// Token refresh happens before the marketplace call.
	srv, ts2, cookie2, m2 := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, nil)
	srv.mu.Lock()
	sess := srv.sessions[cookie2.Value]
	sess.AccessToken = "stale"
	sess.AccessExp = time.Now().Add(-time.Minute)
	srv.mu.Unlock()
	body2, ct2 := multipartBody("GPK1-refresh")
	if resp, data := marketRequest(t, ts2, cookie2, http.MethodPost, "/publisher/api/marketplace/packages", "http://example.test", ct2, body2); resp.StatusCode != http.StatusCreated {
		t.Fatalf("refresh upload status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Auth != "Bearer access-refreshed" {
		t.Fatalf("upload after refresh auth=%q", rec.Auth)
	}
	if m2.refreshCalls != 1 {
		t.Fatalf("refresh calls=%d", m2.refreshCalls)
	}
	_ = m
}

func TestPublisherAdminListForwardsOffsetAndQuery(t *testing.T) {
	var mu sync.Mutex
	var seen []recordedRequest
	accountd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, recordedRequest{Method: r.Method, Path: r.URL.RequestURI(), Auth: r.Header.Get("Authorization")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "applications": []any{}, "limit": 5, "offset": 5})
	}))
	defer accountd.Close()
	_, m, ts := newTestServerWith(t, func(c *Config) { c.AccountdURL = accountd.URL })
	m.mu.Lock()
	m.roles = []string{"admin"}
	m.mu.Unlock()
	cookie := loginForTest(t, m, ts, "/publisher")

	resp, data := marketRequest(t, ts, cookie, http.MethodGet,
		"/publisher/api/admin/applications?status=pending&limit=5&offset=5&query=alice", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"offset":5`) {
		t.Fatalf("admin list status=%d body=%s", resp.StatusCode, data)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("accountd calls=%d", len(seen))
	}
	got := seen[0].Path
	for _, want := range []string{"offset=5", "limit=5", "query=alice", "status=pending"} {
		if !strings.Contains(got, want) {
			t.Fatalf("accountd list path %q missing %s", got, want)
		}
	}
}

func TestPublisherMarketplaceAdminFeatured(t *testing.T) {
	var mu sync.Mutex
	var calls []marketCallRecord
	mkt := fakeMarketplace(t, func(rec marketCallRecord) {
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
	})
	last := func() marketCallRecord {
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			t.Fatalf("no upstream call recorded")
		}
		return calls[len(calls)-1]
	}
	countCalls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}

	_, ts, cookie, _ := newMarketplaceSession(t, mkt.URL, []string{"publisher"}, nil)
	_, adminTS, adminCookie, _ := newMarketplaceSession(t, mkt.URL, []string{"admin"}, nil)

	// Publisher (non-admin) is denied without calling the marketplace.
	before := countCalls()
	if resp, _ := marketRequest(t, ts, cookie, http.MethodGet, "/publisher/api/marketplace/admin/featured", "", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher featured GET status=%d", resp.StatusCode)
	}
	if resp, _ := marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/admin/featured", "http://example.test", "application/json", []byte(`{"items":[]}`)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher featured PUT status=%d", resp.StatusCode)
	}
	if countCalls() != before {
		t.Fatalf("denied requests reached the marketplace")
	}

	// Admin GET forwards with the bearer token and passes the JSON through.
	resp, data := marketRequest(t, adminTS, adminCookie, http.MethodGet, "/publisher/api/marketplace/admin/featured", "", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"blurb":"pick"`) {
		t.Fatalf("admin featured GET status=%d body=%s", resp.StatusCode, data)
	}
	rec := last()
	if rec.Method != http.MethodGet || rec.Path != "/api/v1/marketplace/admin/featured" || rec.Auth != "Bearer access" {
		t.Fatalf("featured GET upstream=%+v", rec)
	}

	// Admin PUT forwards the JSON body with CSRF enforced.
	resp, data = marketRequest(t, adminTS, adminCookie, http.MethodPut, "/publisher/api/marketplace/admin/featured",
		"http://example.test", "application/json", []byte(`{"items":[{"app_id":"com.example.a","blurb":"pick"}]}`))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"ok":true`) {
		t.Fatalf("admin featured PUT status=%d body=%s", resp.StatusCode, data)
	}
	rec = last()
	if rec.Method != http.MethodPut || rec.Path != "/api/v1/marketplace/admin/featured" ||
		!strings.Contains(rec.Body, `"blurb":"pick"`) || rec.ContentType != "application/json" {
		t.Fatalf("featured PUT upstream=%+v", rec)
	}

	// Upstream error status/body passes through unchanged.
	resp, data = marketRequest(t, adminTS, adminCookie, http.MethodPut, "/publisher/api/marketplace/admin/featured",
		"http://example.test", "application/json", []byte(`{"items":[{"app_id":"BAD"}]}`))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_request") {
		t.Fatalf("featured error passthrough status=%d body=%s", resp.StatusCode, data)
	}

	// CSRF: cross-origin PUT is rejected before upstream.
	before = countCalls()
	if resp, _ := marketRequest(t, adminTS, adminCookie, http.MethodPut, "/publisher/api/marketplace/admin/featured",
		"https://evil.example", "application/json", []byte(`{"items":[]}`)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin featured PUT status=%d", resp.StatusCode)
	}
	if resp, _ := marketRequest(t, adminTS, adminCookie, http.MethodPut, "/publisher/api/marketplace/admin/featured",
		"", "", []byte(`{"items":[]}`)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-JSON featured PUT status=%d", resp.StatusCode)
	}
	oversize := []byte(`{"items":[` + strings.Repeat(`{"app_id":"com.example.a","blurb":"x"},`, 700) + `]}`)
	if resp, _ := marketRequest(t, adminTS, adminCookie, http.MethodPut, "/publisher/api/marketplace/admin/featured",
		"http://example.test", "application/json", oversize); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize featured PUT status=%d", resp.StatusCode)
	}
	if countCalls() != before {
		t.Fatalf("rejected writes reached the marketplace")
	}

	// Wrong method on the path returns JSON 405 (not the HTML page) and unknown paths 404.
	resp, data = marketRequest(t, adminTS, adminCookie, http.MethodPost, "/publisher/api/marketplace/admin/featured", "", "", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(string(data), "method_not_allowed") {
		t.Fatalf("featured POST fallback status=%d body=%s", resp.StatusCode, data)
	}
	resp, _ = marketRequest(t, adminTS, adminCookie, http.MethodGet, "/publisher/api/marketplace/admin/nope", "", "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown admin path status=%d", resp.StatusCode)
	}

	// The featured_update audit kind is accepted by the audit proxy.
	resp, data = marketRequest(t, adminTS, adminCookie, http.MethodGet,
		"/publisher/api/marketplace/admin/audit?kind=featured_update&limit=5", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("featured audit filter status=%d body=%s", resp.StatusCode, data)
	}
	rec = last()
	if !strings.Contains(rec.Path, "kind=featured_update") {
		t.Fatalf("featured audit upstream=%+v", rec)
	}

	// Unconfigured marketplace URL returns 503 unsupported for featured routes too.
	_, noMktTS, noMktCookie, _ := newMarketplaceSession(t, "", []string{"admin"}, nil)
	if resp, _ := marketRequest(t, noMktTS, noMktCookie, http.MethodGet, "/publisher/api/marketplace/admin/featured", "", "", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured featured GET status=%d", resp.StatusCode)
	}
}

// Sprint 177: publisher console media upload proxy — session/role/same-origin
// guards, path validation and raw body + content-type forwarding.
func TestPublisherMarketplaceMediaProxy(t *testing.T) {
	var mu sync.Mutex
	var calls []marketCallRecord
	mkt := fakeMarketplace(t, func(rec marketCallRecord) {
		mu.Lock()
		calls = append(calls, rec)
		mu.Unlock()
	})
	last := func() marketCallRecord {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			t.Fatal("marketplace was not called")
		}
		return calls[len(calls)-1]
	}
	countCalls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}

	// Player-only session is refused before any upstream call.
	_, tsPlayer, playerCookie, _ := newMarketplaceSession(t, mkt.URL, []string{"player"}, nil)
	png := []byte{0x89, 'P', 'N', 'G'}
	if resp, data := marketRequest(t, tsPlayer, playerCookie, http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/media/shot-1.png", "http://example.test", "image/png", png); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(data), "forbidden_publisher") {
		t.Fatalf("player upload status=%d body=%s", resp.StatusCode, data)
	}
	if len(calls) != 0 {
		t.Fatalf("player-only upload reached marketplace: %+v", calls)
	}

	_, ts, cookie, _ := newMarketplaceSession(t, mkt.URL, []string{"player", "publisher"}, nil)

	// Upload forwards the raw body, content-type and bearer token.
	resp, data := marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/media/shot-1.png", "http://example.test", "image/png", png)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "store.playos.dev/media/com.example.a/shot-1.png") {
		t.Fatalf("upload status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Method != http.MethodPut || rec.Path != "/api/v1/marketplace/apps/com.example.a/media/shot-1.png" ||
		rec.ContentType != "image/png" || rec.Auth != "Bearer access" || rec.Body != string(png) {
		t.Fatalf("upload upstream=%+v", rec)
	}

	// Cross-origin write is rejected (CSRF guard).
	before := countCalls()
	if resp, _ := marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/media/shot-1.png", "http://evil.test", "image/png", png); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin upload status=%d", resp.StatusCode)
	}

	// Invalid app id / media name never reach the marketplace.
	for _, bad := range []string{
		"/publisher/api/marketplace/apps/-bad/media/shot-1.png",
		"/publisher/api/marketplace/apps/com.example.a/media/UPPER.png",
		"/publisher/api/marketplace/apps/com.example.a/media/shot.gif",
		"/publisher/api/marketplace/apps/com.example.a/media/shot-1",
	} {
		if resp, body := marketRequest(t, ts, cookie, http.MethodPut, bad, "http://example.test", "image/png", png); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid media path %s status=%d body=%s", bad, resp.StatusCode, body)
		}
	}
	if got := countCalls(); got != before {
		t.Fatalf("invalid media paths reached marketplace: calls %d -> %d", before, got)
	}

	// Delete proxies without a body.
	resp, data = marketRequest(t, ts, cookie, http.MethodDelete, "/publisher/api/marketplace/apps/com.example.a/media/shot-1.png", "http://example.test", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"removed":true`) {
		t.Fatalf("delete status=%d body=%s", resp.StatusCode, data)
	}
	if rec := last(); rec.Method != http.MethodDelete || rec.Path != "/api/v1/marketplace/apps/com.example.a/media/shot-1.png" || rec.Body != "" {
		t.Fatalf("delete upstream=%+v", rec)
	}

	// Oversized upload body is rejected by the proxy cap.
	big := bytes.Repeat([]byte{0x89}, mediaProxyMaxBytes+1)
	if resp, data := marketRequest(t, ts, cookie, http.MethodPut, "/publisher/api/marketplace/apps/com.example.a/media/big.png", "http://example.test", "image/png", big); resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(data), "payload_too_large") {
		t.Fatalf("oversize upload status=%d body=%s", resp.StatusCode, data)
	}

	// Audit filter accepts the new media kinds.
	if !validAuditKind("media_upload") || !validAuditKind("media_delete") {
		t.Fatalf("media audit kinds not accepted")
	}
}
