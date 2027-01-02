// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/accounts"
	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tenancy"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tickets"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type fixture struct {
	issuerURL string
	priv      *rsa.PrivateKey
	kid       string
	server    *Server
	signer    *tickets.Signer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-key"
	jwks := map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": b64(priv.N.Bytes()),
		"e": b64(big.NewInt(int64(priv.E)).Bytes()),
	}}}
	var issuerURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	issuerURL = ts.URL

	tenants, byIssuer, err := tenancy.ParseTenants("playos=" + issuerURL + "|" + issuerURL + "/protocol/openid-connect/certs")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tenancy.Config{Tenants: tenants, ByIssuer: byIssuer, AllowedClients: map[string]bool{"playos-device": true, "playos-web": true, "playos-cli": true}}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	keysJSON, _ := json.Marshal(map[string]string{"k1": b64(seed)})
	signer, err := tickets.ParseKeys(string(keysJSON), "k1")
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(accounts.NewMemoryStore(), auth.NewValidator(cfg), signer, "https://tickets.example")
	return &fixture{issuerURL: issuerURL, priv: priv, kid: kid, server: server, signer: signer}
}

func (f *fixture) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": f.kid}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

func (f *fixture) validClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": f.issuerURL, "sub": "acct-1", "azp": "playos-device",
		"tenant": "playos", "preferred_username": "player1",
		"email": "p@example.com", "iat": now, "exp": now + 300,
	}
}

func do(s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func TestHealthAndJWKS(t *testing.T) {
	f := newFixture(t)
	if rec := do(f.server, "GET", "/healthz", "", ""); rec.Code != 200 {
		t.Fatalf("health: %d", rec.Code)
	}
	rec := do(f.server, "GET", "/api/v1/.well-known/jwks.json", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"kty":"OKP"`) {
		t.Fatalf("jwks: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAccountRequiresAuthAndUpserts(t *testing.T) {
	f := newFixture(t)
	if rec := do(f.server, "GET", "/api/v1/account", "", ""); rec.Code != 401 {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	tok := f.token(t, f.validClaims())
	rec := do(f.server, "GET", "/api/v1/account", tok, "")
	if rec.Code != 200 {
		t.Fatalf("account: %d %s", rec.Code, rec.Body.String())
	}
	var acct map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &acct)
	if acct["account_id"] != "acct-1" || acct["display_name"] != "player1" || acct["tenant"] != "playos" {
		t.Fatalf("unexpected account: %v", acct)
	}
}

func TestAccountRejectsBadTenantAndClient(t *testing.T) {
	f := newFixture(t)
	claims := f.validClaims()
	claims["tenant"] = "other"
	if rec := do(f.server, "GET", "/api/v1/account", f.token(t, claims), ""); rec.Code != 401 {
		t.Fatalf("tenant mismatch accepted: %d", rec.Code)
	}
	claims = f.validClaims()
	claims["azp"] = "unlisted-client"
	if rec := do(f.server, "GET", "/api/v1/account", f.token(t, claims), ""); rec.Code != 401 {
		t.Fatalf("client not allowed accepted: %d", rec.Code)
	}
	claims = f.validClaims()
	claims["exp"] = time.Now().Unix() - 3600
	if rec := do(f.server, "GET", "/api/v1/account", f.token(t, claims), ""); rec.Code != 401 {
		t.Fatalf("expired token accepted: %d", rec.Code)
	}
}

func TestTicketsSignAndVerify(t *testing.T) {
	f := newFixture(t)
	tok := f.token(t, f.validClaims())
	rec := do(f.server, "POST", "/api/v1/tickets", tok, `{"service":"cloud-saves","title":"bunnymark"}`)
	if rec.Code != 200 {
		t.Fatalf("tickets: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ExpiresIn != 300 || resp.Ticket == "" {
		t.Fatalf("unexpected ticket response: %+v", resp)
	}
	claims, err := f.signer.Verify(resp.Ticket)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims["aud"] != "cloud-saves" || claims["title"] != "bunnymark" || claims["tenant"] != "playos" || claims["sub"] != "acct-1" {
		t.Fatalf("unexpected claims: %v", claims)
	}
	if claims["iss"] != "https://tickets.example" {
		t.Fatalf("issuer: %v", claims["iss"])
	}
}

func TestTicketsRejectBadRequest(t *testing.T) {
	f := newFixture(t)
	tok := f.token(t, f.validClaims())
	for _, body := range []string{
		`{"service":"Bad Service","title":"x"}`,
		`{"service":"cloud-saves","title":""}`,
		`{"service":"cloud-saves","title":"x","extra":1}`,
		`not json`,
	} {
		if rec := do(f.server, "POST", "/api/v1/tickets", tok, body); rec.Code != 400 {
			t.Fatalf("body %q got %d", body, rec.Code)
		}
	}
}

func TestKeyRotationJWKSContainsAllKeys(t *testing.T) {
	seedA := make([]byte, 32)
	seedB := make([]byte, 32)
	for i := range seedA {
		seedA[i] = byte(i)
		seedB[i] = byte(100 + i)
	}
	keys := map[string]string{"a": b64(seedA), "b": b64(seedB)}
	raw, _ := json.Marshal(keys)
	s, err := tickets.ParseKeys(string(raw), "b")
	if err != nil {
		t.Fatal(err)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(s.JWKS(), &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(jwks.Keys))
	}
	tok, err := s.Sign(map[string]any{"x": 1})
	if err != nil {
		t.Fatal(err)
	}
	header := strings.Split(tok, ".")[0]
	hb, _ := base64.RawURLEncoding.DecodeString(header)
	if !bytes.Contains(hb, []byte(`"kid":"b"`)) {
		t.Fatalf("active kid not used: %s", hb)
	}
}

func TestContextCancellation(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = ctx
	_ = f
}
