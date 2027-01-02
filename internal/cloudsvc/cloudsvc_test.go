// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

type testKey struct {
	kid  string
	seed []byte
	pub  ed25519.PublicKey
}

func newKey(t *testing.T, kid string) testKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1 + len(kid))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return testKey{kid: kid, seed: seed, pub: priv.Public().(ed25519.PublicKey)}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signTicket(t *testing.T, k testKey, claims map[string]any) string {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(k.seed)
	header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": k.kid})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + b64(sig)
}

func validClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://auth.example.test", "sub": "acct-1", "aud": "probe",
		"tenant": "playos", "title": "com.example.game",
		"iat": now.Unix(), "exp": now.Add(300 * time.Second).Unix(), "jti": "ticket-1",
	}
}

type jwksServer struct {
	mu   sync.Mutex
	keys []testKey
	srv  *httptest.Server
}

func newJWKSServer(t *testing.T, keys ...testKey) *jwksServer {
	t.Helper()
	j := &jwksServer{keys: keys}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		j.mu.Lock()
		defer j.mu.Unlock()
		out := make([]map[string]any, 0, len(j.keys))
		for _, k := range j.keys {
			out = append(out, map[string]any{
				"kty": "OKP", "crv": "Ed25519", "kid": k.kid,
				"x": b64(k.pub), "alg": "EdDSA", "use": "sig",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": out})
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *jwksServer) setKeys(keys ...testKey) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys = keys
}

func newTestVerifier(t *testing.T, jwksURL string) *Verifier {
	t.Helper()
	v, err := NewVerifier(context.Background(), Config{
		ServiceName:   "probe",
		TicketIssuer:  "https://auth.example.test",
		TicketJWKSURL: jwksURL,
		Tenants:       map[string]string{"playos": "https://auth.example.test/realms/playos"},
	})
	if err != nil {
		t.Fatal(err)
	}
	v.nowFunc = func() time.Time { return time.Unix(1798230000, 0) }
	return v
}

func TestLoadConfig(t *testing.T) {
	env := map[string]string{
		"DATABASE_URL":           "postgres://u:p@postgres:5432/playos_probe?sslmode=disable",
		"PLAYOS_SERVICE_NAME":    "probe",
		"PLAYOS_TICKET_ISSUER":   "https://auth.playos.dev/",
		"PLAYOS_TENANTS":         "playos=https://auth.playos.dev/realms/playos|http://keycloak:8080/realms/playos/protocol/openid-connect/certs",
		"PLAYOS_RATE_LIMIT_PER_MINUTE": "0",
		"PLAYOS_TRUST_FORWARDED": "1",
	}
	cfg, err := loadConfigFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServiceName != "probe" || cfg.TicketIssuer != "https://auth.playos.dev" ||
		cfg.TicketJWKSURL != "https://auth.playos.dev/api/v1/.well-known/jwks.json" ||
		cfg.Tenants["playos"] == "" || cfg.RateLimitPerMinute != 0 || !cfg.TrustForwarded ||
		cfg.HTTPAddr != ":8080" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if _, err := loadConfigFrom(func(string) string { return "" }); err == nil {
		t.Fatal("empty env accepted")
	}
	env["PLAYOS_RATE_LIMIT_PER_MINUTE"] = "bad"
	if _, err := loadConfigFrom(func(k string) string { return env[k] }); err == nil {
		t.Fatal("invalid rate limit accepted")
	}
}

func TestVerifyTicketValidAndNegative(t *testing.T) {
	k := newKey(t, "k1")
	j := newJWKSServer(t, k)
	v := newTestVerifier(t, j.srv.URL)
	now := v.nowFunc()

	ticket := signTicket(t, k, validClaims(now))
	claims, err := v.VerifyTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "acct-1" || claims.Tenant != "playos" || claims.Title != "com.example.game" || claims.Audience != "probe" {
		t.Fatalf("claims = %+v", claims)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() }},
		{"wrong aud", func(c map[string]any) { c["aud"] = "other" }},
		{"wrong iss", func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{"unknown tenant", func(c map[string]any) { c["tenant"] = "other" }},
		{"bad title", func(c map[string]any) { c["title"] = "../escape" }},
		{"bad subject", func(c map[string]any) { c["sub"] = "bad subject" }},
		{"missing jti", func(c map[string]any) { delete(c, "jti") }},
		{"lifetime too long", func(c map[string]any) { c["exp"] = now.Add(10 * time.Minute).Unix() }},
	}
	for _, tc := range cases {
		c := validClaims(now)
		tc.mutate(c)
		if _, err := v.VerifyTicket(signTicket(t, k, c)); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}

	for _, raw := range []string{"", "not-a-jwt", "a.b", "a.b.c"} {
		if _, err := v.VerifyTicket(raw); err == nil {
			t.Fatalf("malformed %q accepted", raw)
		}
	}

	// Wrong key / signature.
	bad := k
	bad.seed = append([]byte(nil), k.seed...)
	bad.seed[0] ^= 0xff
	if _, err := v.VerifyTicket(signTicket(t, bad, validClaims(now))); err == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestJWKSRefreshOnKidMiss(t *testing.T) {
	k1 := newKey(t, "k1")
	k2 := newKey(t, "k2")
	j := newJWKSServer(t, k1)
	v := newTestVerifier(t, j.srv.URL)
	now := v.nowFunc()
	if _, err := v.VerifyTicket(signTicket(t, k1, validClaims(now))); err != nil {
		t.Fatal(err)
	}
	// Server rotates: k2 becomes available; a k2 ticket must trigger a refresh.
	j.setKeys(k1, k2)
	claims, err := v.VerifyTicket(signTicket(t, k2, validClaims(now)))
	if err != nil {
		t.Fatalf("rotation refresh failed: %v", err)
	}
	if claims.Subject != "acct-1" {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestProbeMiddleware(t *testing.T) {
	k := newKey(t, "k1")
	j := newJWKSServer(t, k)
	v := newTestVerifier(t, j.srv.URL)
	now := v.nowFunc()
	h := NewProbeHandler(v, nil)

	ticket := signTicket(t, k, validClaims(now))
	req := httptest.NewRequest(http.MethodGet, "http://svc/api/v1/probe/com.example.game", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid ticket status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["tenant"] != "playos" || body["title"] != "com.example.game" || body["account"] != "acct-1" {
		t.Fatalf("probe body = %v", body)
	}

	// Path title must match the ticket title.
	req = httptest.NewRequest(http.MethodGet, "http://svc/api/v1/probe/other.game", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"forbidden"`) {
		t.Fatalf("path mismatch status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Missing ticket -> 401 JSON envelope.
	req = httptest.NewRequest(http.MethodGet, "http://svc/api/v1/probe/com.example.game", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"unauthenticated"`) {
		t.Fatalf("missing ticket status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Health.
	req = httptest.NewRequest(http.MethodGet, "http://svc/healthz", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d", rec.Code)
	}
}

func TestRateLimiter(t *testing.T) {
	k := newKey(t, "k1")
	j := newJWKSServer(t, k)
	v := newTestVerifier(t, j.srv.URL)
	now := v.nowFunc()
	ticket := signTicket(t, k, validClaims(now))
	limiter := NewRateLimiter(1, false)

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { WriteJSON(w, http.StatusOK, map[string]bool{"ok": true}) })
	h := ServiceAuth(limiter.Middleware(inner), v, "probe", "")
	for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		req := httptest.NewRequest(http.MethodGet, "http://svc/x", nil)
		req.Header.Set("Authorization", "Bearer "+ticket)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("request %d status=%d want=%d body=%s", i, rec.Code, want, rec.Body.String())
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") != "60" {
			t.Fatalf("missing Retry-After")
		}
	}
	if !NewRateLimiter(0, false).Allow("any") {
		t.Fatal("zero limit should allow")
	}
}

func TestMigrationNamesAndRunner(t *testing.T) {
	fsys := fstest.MapFS{
		"0002_second.sql": &fstest.MapFile{Data: []byte("SELECT 2;")},
		"0001_first.sql":  &fstest.MapFile{Data: []byte("SELECT 1;")},
		"README.md":       &fstest.MapFile{Data: []byte("ignored")},
	}
	names, err := MigrationNames(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] != "0001_first.sql" || names[1] != "0002_second.sql" {
		t.Fatalf("names = %v", names)
	}
	dsn := os.Getenv("PLAYOS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PLAYOS_TEST_DATABASE_URL not set; DB integration test skipped")
	}
	db, err := OpenDB(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mig := fstest.MapFS{"0001_test.sql": &fstest.MapFile{Data: []byte(`CREATE TABLE IF NOT EXISTS cloudsvc_probe_test (id TEXT PRIMARY KEY);`)}}
	if err := RunMigrations(context.Background(), db, mig); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(context.Background(), db, mig); err != nil {
		t.Fatalf("idempotent second run: %v", err)
	}
}
