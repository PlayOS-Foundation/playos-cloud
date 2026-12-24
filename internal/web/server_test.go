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
	mu        sync.Mutex
	challenge string
	nonce     string
	key       *rsa.PrivateKey
	kid       string
	issuer    string
	lastBody  url.Values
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
	m.mu.Unlock()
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
	claims, _ := json.Marshal(map[string]any{
		"sub": "account-1", "email": "player@example.test",
		"preferred_username": "player", "iss": m.issuer,
		"aud": "playos-web", "nonce": nonce, "exp": exp, "iat": time.Now().Unix(),
	})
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
	srv, err := New(Config{
		Issuer:          m.issuer,
		ClientID:        "playos-web",
		RedirectURL:     "http://example.test/auth/callback",
		TokenURL:        oidc.URL + "/realms/playos/protocol/openid-connect/token",
		JWKSURL:         oidc.URL + "/realms/playos/protocol/openid-connect/certs",
		DeviceVerifyURL: m.issuer + "/device",
		SiteDir:         site,
		SessionKey:      []byte("test-session-key"),
	})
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
	_ = client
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
