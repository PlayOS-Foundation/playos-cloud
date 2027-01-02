// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func loginForTest(t *testing.T, m *mockOIDC, ts *httptest.Server, next string) *http.Cookie {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(ts.URL + "/auth/login?next=" + url.QueryEscape(next))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status=%d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	m.mu.Lock()
	m.challenge = q.Get("code_challenge")
	m.nonce = q.Get("nonce")
	m.mu.Unlock()
	var stateCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == stateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("missing state cookie")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/auth/callback?code=test-code&state="+url.QueryEscape(q.Get("state")), nil)
	req.AddCookie(stateCookie)
	cb, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cb.Body.Close()
	if cb.StatusCode != http.StatusFound {
		t.Fatalf("callback status=%d", cb.StatusCode)
	}
	for _, c := range cb.Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("missing session cookie")
	return nil
}

type recordedRequest struct {
	Method string
	Path   string
	Auth   string
	Body   string
}

func TestPublisherPageAndAuthRequired(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/publisher")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Become a PlayOS publisher") {
		t.Fatalf("publisher page status=%d body=%s", resp.StatusCode, body)
	}
	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/publisher/api/me"},
		{http.MethodPost, "/publisher/api/apply"},
		{http.MethodGet, "/publisher/api/admin/applications"},
	} {
		req, _ := http.NewRequest(call.method, ts.URL+call.path, strings.NewReader("{}"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), "auth_required") {
			t.Fatalf("%s %s -> %d %s", call.method, call.path, resp.StatusCode, data)
		}
	}
}

func TestPublisherProxyAndCSRF(t *testing.T) {
	var mu sync.Mutex
	var seen []recordedRequest
	accountd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, recordedRequest{Method: r.Method, Path: r.URL.RequestURI(), Auth: r.Header.Get("Authorization"), Body: string(data)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/publisher/application" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "username": "player", "role": "none", "application": nil,
			})
			return
		}
		if r.URL.Path == "/api/v1/publisher/applications" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true,"application":{"id":1,"status":"pending"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer accountd.Close()

	_, m, ts := newTestServerWith(t, func(c *Config) { c.AccountdURL = accountd.URL })
	cookie := loginForTest(t, m, ts, "/publisher")

	call := func(method, path, origin, sfs, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.AddCookie(cookie)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, data
	}

	resp, data := call(http.MethodGet, "/publisher/api/me", "", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"role":"none"`) {
		t.Fatalf("me status=%d body=%s", resp.StatusCode, data)
	}
	if len(seen) != 1 || seen[0].Path != "/api/v1/publisher/application" || seen[0].Auth != "Bearer access" {
		t.Fatalf("accountd saw %+v", seen)
	}

	// Same-origin apply is proxied.
	resp, data = call(http.MethodPost, "/publisher/api/apply", "http://example.test", "", `{"publisher_name":"A","reason":"long enough reason"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("apply status=%d body=%s", resp.StatusCode, data)
	}
	mu.Lock()
	last := seen[len(seen)-1]
	mu.Unlock()
	if last.Path != "/api/v1/publisher/applications" || last.Body != `{"publisher_name":"A","reason":"long enough reason"}` || last.Auth != "Bearer access" {
		t.Fatalf("apply proxy request = %+v", last)
	}
	// Cross-origin POST rejected before hitting accountd.
	mu.Lock()
	before := len(seen)
	mu.Unlock()
	for _, tc := range []struct{ origin, sfs string }{
		{"https://evil.test", ""},
		{"", "cross-site"},
	} {
		resp, _ = call(http.MethodPost, "/publisher/api/apply", tc.origin, tc.sfs, `{}`)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf origin=%q sfs=%q status=%d", tc.origin, tc.sfs, resp.StatusCode)
		}
	}
	mu.Lock()
	after := len(seen)
	mu.Unlock()
	if after != before {
		t.Fatalf("cross-origin request reached accountd")
	}
}

func TestPublisherAdminAndRefresh(t *testing.T) {
	var mu sync.Mutex
	var seen []recordedRequest
	accountd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, recordedRequest{Method: r.Method, Path: r.URL.RequestURI(), Auth: r.Header.Get("Authorization"), Body: string(data)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/publisher/applications" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"applications":[{"id":7,"status":"pending"}]}`))
		case strings.HasSuffix(r.URL.Path, "/approve"):
			_, _ = w.Write([]byte(`{"ok":true,"application":{"id":7,"status":"approved"}}`))
		case strings.HasSuffix(r.URL.Path, "/reject"):
			_, _ = w.Write([]byte(`{"ok":true,"application":{"id":7,"status":"rejected"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer accountd.Close()

	// Non-admin session: admin endpoints -> 403, never proxied.
	_, m, ts := newTestServerWith(t, func(c *Config) { c.AccountdURL = accountd.URL })
	cookie := loginForTest(t, m, ts, "/publisher")
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/publisher/api/admin/applications", nil)
	req.AddCookie(cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(seen) != 0 {
		t.Fatalf("non-admin list status=%d seen=%d", resp.StatusCode, len(seen))
	}

	// Admin session: list/approve/reject proxied with expected paths.
	m.mu.Lock()
	m.roles = []string{"admin"}
	m.mu.Unlock()
	_, m2, ts2 := newTestServerWith(t, func(c *Config) { c.AccountdURL = accountd.URL })
	m2.mu.Lock()
	m2.roles = []string{"admin"}
	m2.mu.Unlock()
	adminCookie := loginForTest(t, m2, ts2, "/publisher")

	post := func(cookie *http.Cookie, method, path, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, ts2.URL+path, strings.NewReader(body))
		req.AddCookie(cookie)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, data
	}
	resp, data := post(adminCookie, http.MethodGet, "/publisher/api/admin/applications?status=pending&limit=5", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"id":7`) {
		t.Fatalf("admin list status=%d body=%s", resp.StatusCode, data)
	}
	resp, _ = post(adminCookie, http.MethodPost, "/publisher/api/admin/applications/7/approve", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status=%d", resp.StatusCode)
	}
	resp, _ = post(adminCookie, http.MethodPost, "/publisher/api/admin/applications/7/reject", `{"reason":"no"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reject status=%d", resp.StatusCode)
	}
	if resp, _ := post(adminCookie, http.MethodPost, "/publisher/api/admin/applications/abc/approve", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bad id status=%d", resp.StatusCode)
	}
	mu.Lock()
	paths := []string{}
	for _, s := range seen {
		paths = append(paths, s.Method+" "+s.Path+" "+s.Auth)
	}
	mu.Unlock()
	joined := strings.Join(paths, "\n")
	for _, want := range []string{
		"GET /api/v1/publisher/applications?limit=5&status=pending Bearer access",
		"POST /api/v1/publisher/applications/7/approve Bearer access",
		"POST /api/v1/publisher/applications/7/reject Bearer access",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("accountd calls missing %q:\n%s", want, joined)
		}
	}
}

func TestPublisherAccessTokenRefresh(t *testing.T) {
	var authSeen string
	var mu sync.Mutex
	accountd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authSeen = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"role":"none"}`))
	}))
	defer accountd.Close()
	srv, m, ts := newTestServerWith(t, func(c *Config) { c.AccountdURL = accountd.URL })
	cookie := loginForTest(t, m, ts, "/publisher")

	srv.mu.Lock()
	sess := srv.sessions[cookie.Value]
	sess.AccessToken = "old-access"
	sess.AccessExp = time.Now().Add(-time.Minute)
	srv.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/publisher/api/me", nil)
	req.AddCookie(cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me after refresh status=%d", resp.StatusCode)
	}
	mu.Lock()
	got := authSeen
	mu.Unlock()
	if got != "Bearer access-refreshed" {
		t.Fatalf("accountd auth = %q", got)
	}
	if m.refreshCalls != 1 {
		t.Fatalf("refresh calls = %d", m.refreshCalls)
	}
	srv.mu.Lock()
	updated := srv.sessions[cookie.Value]
	srv.mu.Unlock()
	if updated.AccessToken != "access-refreshed" || updated.RefreshToken != "refresh-2" {
		t.Fatalf("session tokens not updated: %+v", updated)
	}
}
