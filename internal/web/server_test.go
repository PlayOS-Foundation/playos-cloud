// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockOIDC struct {
	mu           sync.Mutex
	challenge    string
	nonce        string
	key          *rsa.PrivateKey
	kid          string
	issuer       string
	lastBody     url.Values
	roles        []string
	refreshCalls int
}

func (m *mockOIDC) jwks(w http.ResponseWriter, r *http.Request) {
	pub := &m.key.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eb := big.NewInt(int64(pub.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eb)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kid": m.kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": n, "e": e,
		}},
	})
}

func (m *mockOIDC) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	body := r.PostForm
	m.mu.Lock()
	m.lastBody = body
	challenge := m.challenge
	nonce := m.nonce
	roles := append([]string{}, m.roles...)
	m.mu.Unlock()
	if body.Get("grant_type") == "refresh_token" {
		if body.Get("client_id") != "playos-web" || body.Get("refresh_token") == "" {
			http.Error(w, "bad refresh request", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.refreshCalls++
		m.mu.Unlock()
		idToken := m.makeIDToken("", time.Now().Add(5*time.Minute).Unix())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-refreshed", "refresh_token": "refresh-2",
			"id_token": idToken, "expires_in": 300,
		})
		_ = roles
		return
	}
	if body.Get("client_id") != "playos-web" || body.Get("redirect_uri") != m.redirectURI() ||
		body.Get("code") != "test-code" {
		http.Error(w, "bad token request", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(body.Get("code_verifier")))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	if got != challenge {
		http.Error(w, "pkce mismatch", http.StatusBadRequest)
		return
	}
	idToken := m.makeIDToken(nonce, time.Now().Add(5*time.Minute).Unix())
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access", "refresh_token": "refresh",
		"id_token": idToken, "expires_in": 300,
	})
}

var mockRedirect string

func (m *mockOIDC) redirectURI() string { return mockRedirect }

func (m *mockOIDC) makeIDToken(nonce string, exp int64) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": m.kid, "typ": "JWT"})
	claimMap := map[string]any{
		"sub": "account-1", "email": "player@example.test",
		"preferred_username": "player", "iss": m.issuer,
		"aud": "playos-web", "nonce": nonce, "exp": exp, "iat": time.Now().Unix(),
	}
	m.mu.Lock()
	if len(m.roles) > 0 {
		claimMap["roles"] = append([]string{}, m.roles...)
	}
	m.mu.Unlock()
	claims, _ := json.Marshal(claimMap)
	enc := base64.RawURLEncoding.EncodeToString
	unsigned := enc(header) + "." + enc(claims)
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return unsigned + "." + enc(sig)
}

func newTestServer(t *testing.T) (*Server, *mockOIDC, *httptest.Server) {
	return newTestServerWith(t, nil)
}

func newTestServerWith(t *testing.T, mutate func(*Config)) (*Server, *mockOIDC, *httptest.Server) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOIDC{key: key, kid: "test-key"}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/playos/protocol/openid-connect/certs", m.jwks)
	mux.HandleFunc("/realms/playos/protocol/openid-connect/token", m.token)
	oidc := httptest.NewServer(mux)
	t.Cleanup(oidc.Close)
	m.issuer = oidc.URL + "/realms/playos"

	site := t.TempDir()
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>PlayOS</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "publish.html"), []byte("<h1>Become a PlayOS publisher</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Issuer:          m.issuer,
		ClientID:        "playos-web",
		RedirectURL:     "http://example.test/auth/callback",
		TokenURL:        oidc.URL + "/realms/playos/protocol/openid-connect/token",
		JWKSURL:         oidc.URL + "/realms/playos/protocol/openid-connect/certs",
		DeviceVerifyURL: m.issuer + "/device",
		SiteDir:         site,
		SessionKey:      []byte("test-session-key"),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	mockRedirect = "http://example.test/auth/callback"
	return srv, m, ts
}

func TestLoginCallbackAndSession(t *testing.T) {
	_, m, ts := newTestServer(t)
	m.mu.Lock()
	m.roles = []string{"player"}
	m.mu.Unlock()
	client := ts.Client()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := noRedirect.Get(ts.URL + "/auth/login?next=/activate?user_code=ABCD-EFGH")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	if q.Get("client_id") != "playos-web" || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("unexpected authorize query: %v", q)
	}
	state := q.Get("state")
	if state == "" || q.Get("nonce") == "" {
		t.Fatal("missing state/nonce")
	}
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

	req, _ := http.NewRequest("GET", ts.URL+"/auth/callback?code=test-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(stateCookie)
	cbResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(cbResp.Body)
		t.Fatalf("callback status = %d body=%s", cbResp.StatusCode, body)
	}
	if got := cbResp.Header.Get("Location"); got != "/activate?user_code=ABCD-EFGH" {
		t.Fatalf("callback redirect = %q", got)
	}
	var sessionCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("missing session cookie")
	}

	req, _ = http.NewRequest("GET", ts.URL+"/auth/session", nil)
	req.AddCookie(sessionCookie)
	sResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	var sess map[string]any
	if err := json.NewDecoder(sResp.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	if sess["authenticated"] != true || sess["email"] != "player@example.test" || sess["username"] != "player" {
		t.Fatalf("session = %v", sess)
	}
	roles, ok := sess["roles"].([]any)
	if !ok || len(roles) != 1 || roles[0] != "player" {
		t.Fatalf("session roles = %v (want [player])", sess["roles"])
	}
	_ = client
}

// S142: /auth/session is additive with the caller's own realm roles; signed-out
// sessions never carry roles, and roles are read-only (no other user's data).
func TestSessionRolesAreCallerOnly(t *testing.T) {
	_, m, ts := newTestServer(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client := ts.Client()

	// Signed out: authenticated=false and no roles field.
	resp, err := client.Get(ts.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	var anon map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&anon); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if anon["authenticated"] != false {
		t.Fatalf("anon session = %v", anon)
	}
	if _, present := anon["roles"]; present {
		t.Fatalf("signed-out session must not carry roles: %v", anon)
	}

	// Authenticated with publisher + admin roles: both returned verbatim.
	m.mu.Lock()
	m.roles = []string{"player", "publisher", "admin"}
	m.mu.Unlock()
	resp, err = noRedirect.Get(ts.URL + "/auth/login?next=/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	m.mu.Lock()
	m.challenge = q.Get("code_challenge")
	m.nonce = q.Get("nonce")
	m.mu.Unlock()
	state := q.Get("state")
	var stateCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == stateCookieName {
			stateCookie = c
		}
	}
	req, _ := http.NewRequest("GET", ts.URL+"/auth/callback?code=test-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(stateCookie)
	cbResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	var sessionCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	req, _ = http.NewRequest("GET", ts.URL+"/auth/session", nil)
	req.AddCookie(sessionCookie)
	sResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	var sess map[string]any
	if err := json.NewDecoder(sResp.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	roles, ok := sess["roles"].([]any)
	if !ok || len(roles) != 3 {
		t.Fatalf("roles = %v", sess["roles"])
	}
	want := []string{"player", "publisher", "admin"}
	for i, r := range want {
		if roles[i] != r {
			t.Fatalf("roles = %v want %v", roles, want)
		}
	}
}

func TestActivateRedirects(t *testing.T) {
	_, _, ts := newTestServer(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Unauthenticated code submit -> login with the code in next.
	resp, err := noRedirect.Get(ts.URL + "/activate?user_code=abcd-efgh")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/auth/login?next=") || !strings.Contains(loc, "ABCD-EFGH") {
		t.Fatalf("location = %q", loc)
	}

	// Invalid code -> 400 with form.
	resp, err = noRedirect.Get(ts.URL + "/activate?user_code=bad!code")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid code status = %d", resp.StatusCode)
	}

	// No code -> form page.
	resp, err = noRedirect.Get(ts.URL + "/activate")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Link your PlayOS device") {
		t.Fatalf("activate page status=%d", resp.StatusCode)
	}
}

func TestActivateRequiresValidCodeAndToken(t *testing.T) {
	srv, _, _ := newTestServer(t)
	if normalizeUserCode("abcd-efgh") != "ABCD-EFGH" {
		t.Fatal("normalize failed")
	}
	if normalizeUserCode("ab") != "" || normalizeUserCode("a b c d") != "" {
		t.Fatal("invalid code accepted")
	}
	// Clean next rejects external redirects.
	if cleanNext("https://evil.test/") != "/" || cleanNext("//evil.test") != "/" {
		t.Fatal("open redirect accepted")
	}
	if cleanNext("/activate?user_code=X") != "/activate?user_code=X" {
		t.Fatal("valid next rejected")
	}
	_ = srv
}

func TestStaticIndex(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "PlayOS") {
		t.Fatalf("index status=%d body=%s", resp.StatusCode, body)
	}
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status=%d", resp.StatusCode)
	}
}

func TestAllowedNextOrigins(t *testing.T) {
	srv, _, _ := newTestServerWith(t, func(c *Config) {
		c.AllowedNextOrigins = []string{"https://store.playos.dev/", "http://localhost:8000"}
	})
	cases := map[string]string{
		"":                              "/",
		"/activate?user_code=ABCD-EFGH": "/activate?user_code=ABCD-EFGH",
		"/":                             "/",
		"https://store.playos.dev/":     "https://store.playos.dev/",
		"https://store.playos.dev/app/com.example": "https://store.playos.dev/app/com.example",
		"https://store.playos.dev":                 "https://store.playos.dev",
		"http://localhost:8000/?catalog=c.json":    "http://localhost:8000/?catalog=c.json",
		// Rejections: other hosts, lookalikes, scheme downgrade/mismatch, userinfo, schemes.
		"https://evil.test/":                  "/",
		"https://store.playos.dev.evil.test/": "/",
		"https://evil.store.playos.dev/":      "/",
		"https://store.playos.dev@evil.test/": "/",
		"http://store.playos.dev/":            "/",
		"https://store.playos.dev:8443/":      "/",
		"//store.playos.dev/":                 "/",
		"javascript:alert(1)":                 "/",
		"https://store.playos.dev/\\evil":     "/",
		" https://store.playos.dev/":          "/",
		"http://localhost:8001/":              "/",
	}
	for raw, want := range cases {
		if got := srv.allowedNext(raw); got != want {
			t.Fatalf("allowedNext(%q) = %q, want %q", raw, got, want)
		}
	}
	// Default config keeps absolute URLs rejected.
	plain, _, _ := newTestServer(t)
	if got := plain.allowedNext("https://store.playos.dev/"); got != "/" {
		t.Fatalf("default allowedNext accepted absolute URL: %q", got)
	}
}

func TestInvalidAllowedOrigins(t *testing.T) {
	for _, bad := range []string{"https://store.playos.dev/path", "not-a-url", "ftp://store.playos.dev", "https://user@store.playos.dev"} {
		if _, err := New(Config{
			Issuer: "https://auth.example/realms/playos", ClientID: "playos-web",
			RedirectURL:        "https://auth.example/auth/callback",
			AllowedNextOrigins: []string{bad},
		}); err == nil {
			t.Fatalf("AllowedNextOrigins %q accepted", bad)
		}
		if _, err := New(Config{
			Issuer: "https://auth.example/realms/playos", ClientID: "playos-web",
			RedirectURL: "https://auth.example/auth/callback",
			CORSOrigins: []string{bad},
		}); err == nil {
			t.Fatalf("CORSOrigins %q accepted", bad)
		}
	}
}

func TestCORSHeadersOnSessionAndLogout(t *testing.T) {
	_, _, ts := newTestServerWith(t, func(c *Config) {
		c.CORSOrigins = []string{"https://store.playos.dev", "https://playos.dev"}
	})
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	get := func(path, origin string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	// Allowed origin on /auth/session.
	resp := get("/auth/session", "https://store.playos.dev")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status=%d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://store.playos.dev" {
		t.Fatalf("ACAO=%q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("ACAC=%q", got)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Origin") {
		t.Fatalf("missing Vary: Origin (%v)", resp.Header.Values("Vary"))
	}
	// Second allowed origin (playos.dev) for the session-aware Store link.
	resp = get("/auth/session", "https://playos.dev")
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://playos.dev" {
		t.Fatalf("playos.dev ACAO=%q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	// Disallowed origin gets no CORS grant (not even wildcard).
	resp = get("/auth/session", "https://evil.test")
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed origin got ACAO=%q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Origin") {
		t.Fatalf("disallowed origin missing Vary: Origin")
	}
	// No Origin header -> no CORS grant.
	resp = get("/auth/session", "")
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("no-origin request got ACAO")
	}
	// Preflight.
	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/auth/session", nil)
	req.Header.Set("Origin", "https://store.playos.dev")
	req.Header.Set("Access-Control-Request-Method", "GET")
	pResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusNoContent ||
		pResp.Header.Get("Access-Control-Allow-Origin") != "https://store.playos.dev" ||
		pResp.Header.Get("Access-Control-Allow-Credentials") != "true" ||
		!strings.Contains(pResp.Header.Get("Access-Control-Allow-Methods"), "GET") {
		t.Fatalf("preflight status=%d headers=%v", pResp.StatusCode, pResp.Header)
	}
	// Logout carries CORS headers for the portal and redirects.
	resp = get("/auth/logout", "https://store.playos.dev")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("logout status=%d", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://store.playos.dev" ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("logout CORS headers missing: %v", resp.Header)
	}
	// Unrelated endpoints do not gain CORS headers from this setting.
	resp = get("/healthz", "https://store.playos.dev")
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("healthz unexpectedly got CORS header")
	}
}

func TestActivateAndErrorPageLocalization(t *testing.T) {
	_, _, ts := newTestServerWith(t, nil)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := http.Get(ts.URL + "/activate?lang=de")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate de status=%d", resp.StatusCode)
	}
	html := string(body)
	for _, want := range []string{`<html lang="de">`, "Ihr PlayOS-Gerät verknüpfen", "Gerätecode", "Weiter", "style.css?v=8", `hreflang="de"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("activate de missing %q", want)
		}
	}
	// Unknown locales fall back to English.
	resp, err = http.Get(ts.URL + "/activate?lang=xx")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `<html lang="en">`) || !strings.Contains(string(body), "Link your PlayOS device") {
		t.Fatalf("activate fallback not English: %s", body)
	}
	// The error page honours ?lang=de too.
	resp, err = noRedirect.Get(ts.URL + "/auth/callback?lang=de")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback error status=%d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `<html lang="de">`) || !strings.Contains(string(body), "Anmeldefehler") || !strings.Contains(string(body), "Erneut versuchen") {
		t.Fatalf("error page de missing localized text: %s", body)
	}
	// The activate page sets the shared locale cookie when ?lang= is explicit.
	resp, err = http.Get(ts.URL + "/activate?lang=de")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	foundCookie := false
	for _, c := range resp.Cookies() {
		if c.Name == "playos.lang" && c.Value == "de" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("missing playos.lang cookie")
	}
}

func TestLogoutHonoursAllowedNext(t *testing.T) {
	_, _, ts := newTestServerWith(t, func(c *Config) {
		c.AllowedNextOrigins = []string{"https://store.playos.dev", "https://playos.dev"}
	})
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cases := []struct{ query, want string }{
		{"", "http://example.test/"},
		{"?next=" + url.QueryEscape("https://playos.dev/"), "https://playos.dev/"},
		{"?next=" + url.QueryEscape("https://store.playos.dev/app/com.example.demo"), "https://store.playos.dev/app/com.example.demo"},
		{"?next=" + url.QueryEscape("https://evil.test/"), "http://example.test/"},
		{"?next=" + url.QueryEscape("//evil.test/"), "http://example.test/"},
		{"?next=" + url.QueryEscape("/activate"), "http://example.test/activate"},
	}
	for _, tc := range cases {
		resp, err := noRedirect.Get(ts.URL + "/auth/logout" + tc.query)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("logout%s status=%d", tc.query, resp.StatusCode)
		}
		if got := resp.Header.Get("Location"); got != tc.want {
			t.Fatalf("logout%s Location=%q want %q", tc.query, got, tc.want)
		}
	}
}

func TestLoginReturnsToAllowedAbsoluteOrigin(t *testing.T) {
	_, m, ts := newTestServerWith(t, func(c *Config) {
		c.AllowedNextOrigins = []string{"https://store.playos.dev"}
	})
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	nextURL := "https://store.playos.dev/app/com.example.demo"
	resp, err := noRedirect.Get(ts.URL + "/auth/login?next=" + url.QueryEscape(nextURL))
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
	cbResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback status=%d", cbResp.StatusCode)
	}
	if got := cbResp.Header.Get("Location"); got != nextURL {
		t.Fatalf("callback redirect = %q, want %q", got, nextURL)
	}
	// A callback whose signed state carries a non-allowlisted absolute URL is
	// rejected to "/" by the callback-side check.
	altered, _, _ := newTestServerWith(t, func(c *Config) {
		c.AllowedNextOrigins = []string{"https://store.playos.dev"}
	})
	if got := altered.allowedNext("https://evil.test/" + nextURL); got != "/" {
		t.Fatalf("callback accepted unlisted next: %q", got)
	}
}
