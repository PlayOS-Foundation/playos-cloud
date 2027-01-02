// SPDX-License-Identifier: AGPL-3.0-only

package saves

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
	savesmigrations "github.com/PlayOS-Foundation/playos-cloud/internal/saves/migrations"
)

/* ── In-memory store for handler tests ──────────────────────────── */

type memSlot struct {
	meta    Meta
	payload []byte
}

type memStore struct {
	mu    sync.Mutex
	slots map[string]map[string]memSlot // tenant|title|account -> slot
}

func newMemStore() *memStore {
	return &memStore{slots: make(map[string]map[string]memSlot)}
}

func memKey(tenant, title, account string) string {
	return tenant + "\x00" + title + "\x00" + account
}

func (m *memStore) Ping(context.Context) error { return nil }

func (m *memStore) List(_ context.Context, tenant, title, account string) ([]Meta, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Meta, 0)
	var total int64
	slots := m.slots[memKey(tenant, title, account)]
	for _, s := range slots {
		out = append(out, s.meta)
		total += s.meta.Size
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out, total, nil
}

func (m *memStore) Get(_ context.Context, tenant, title, account, slot string) (Meta, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.slots[memKey(tenant, title, account)][slot]
	if !ok {
		return Meta{}, nil, ErrNotFound
	}
	cp := append([]byte(nil), s.payload...)
	return s.meta, cp, nil
}

func (m *memStore) Put(_ context.Context, tenant, title, account, slot string,
	baseVersion int, sha string, payload []byte, limits Limits, now time.Time) (Meta, error) {
	if int64(len(payload)) > limits.MaxBytes {
		return Meta{}, ErrTooLarge
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := memKey(tenant, title, account)
	slots := m.slots[key]
	if slots == nil {
		slots = make(map[string]memSlot)
		m.slots[key] = slots
	}
	cur, exists := slots[slot]
	if !exists {
		if baseVersion != 0 {
			return Meta{}, &ConflictError{Current: nil}
		}
		if len(slots) >= limits.MaxSlots {
			return Meta{}, ErrQuota
		}
		var total int64
		for _, s := range slots {
			total += s.meta.Size
		}
		if total+int64(len(payload)) > limits.MaxTotalBytes {
			return Meta{}, ErrQuota
		}
		meta := Meta{Slot: slot, Version: 1, SHA256: sha, Size: int64(len(payload)), UpdatedAt: now.Unix()}
		slots[slot] = memSlot{meta: meta, payload: append([]byte(nil), payload...)}
		return meta, nil
	}
	if baseVersion != cur.meta.Version {
		cp := cur.meta
		return Meta{}, &ConflictError{Current: &cp}
	}
	var total int64
	for _, s := range slots {
		total += s.meta.Size
	}
	if total-cur.meta.Size+int64(len(payload)) > limits.MaxTotalBytes {
		return Meta{}, ErrQuota
	}
	meta := Meta{Slot: slot, Version: cur.meta.Version + 1, SHA256: sha, Size: int64(len(payload)), UpdatedAt: now.Unix()}
	slots[slot] = memSlot{meta: meta, payload: append([]byte(nil), payload...)}
	return meta, nil
}

func (m *memStore) Delete(_ context.Context, tenant, title, account, slot string, baseVersion int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	slots := m.slots[memKey(tenant, title, account)]
	cur, exists := slots[slot]
	if !exists {
		return nil
	}
	if baseVersion != cur.meta.Version {
		cp := cur.meta
		return &ConflictError{Current: &cp}
	}
	delete(slots, slot)
	return nil
}

/* ── Test signer/verifier helpers ───────────────────────────────── */

type testSigner struct {
	kid  string
	seed []byte
	pub  ed25519.PublicKey
}

func newTestSigner(t *testing.T, kid string) testSigner {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7 + len(kid))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return testSigner{kid: kid, seed: seed, pub: priv.Public().(ed25519.PublicKey)}
}

func b64enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s testSigner) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": s.kid})
	payload, _ := json.Marshal(claims)
	input := b64enc(header) + "." + b64enc(payload)
	return input + "." + b64enc(ed25519.Sign(ed25519.NewKeyFromSeed(s.seed), []byte(input)))
}

func newJWKS(t *testing.T, s testSigner) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "OKP", "crv": "Ed25519", "kid": s.kid, "x": b64enc(s.pub), "alg": "EdDSA", "use": "sig",
		}}})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func testVerifier(t *testing.T, jwksURL string) *cloudsvc.Verifier {
	t.Helper()
	v, err := cloudsvc.NewVerifier(context.Background(), cloudsvc.Config{
		ServiceName: "saves", TicketIssuer: "https://auth.example.test", TicketJWKSURL: jwksURL,
		Tenants: map[string]string{
			"playos":  "https://auth.example.test/realms/playos",
			"tenant2": "https://auth.example.test/realms/tenant2",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func ticketClaims(tenant, title, sub, aud string, now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://auth.example.test", "sub": sub, "aud": aud,
		"tenant": tenant, "title": title, "iat": now.Unix(),
		"exp": now.Add(300 * time.Second).Unix(), "jti": "jti-" + sub,
	}
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func uploadBody(base int, payload string) string {
	raw := []byte(payload)
	b, _ := json.Marshal(map[string]any{
		"base_version":   base,
		"sha256":         shaHex(raw),
		"payload_base64": base64.StdEncoding.EncodeToString(raw),
	})
	return string(b)
}

func doReq(srv http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://svc"+path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return e.Error
}

/* ── Tests ──────────────────────────────────────────────────────── */

func TestModelValidation(t *testing.T) {
	for _, ok := range []string{"a", "autosave", "chapter-1_slot.a", "a" + strings.Repeat("b", 63)} {
		if !ValidSlot(ok) {
			t.Errorf("ValidSlot(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", ".hidden", "Bad", "has/slash", "a b", strings.Repeat("a", 65), "-dash"} {
		if ValidSlot(bad) {
			t.Errorf("ValidSlot(%q) = true", bad)
		}
	}
	if !ValidSHA256(strings.Repeat("a", 64)) || ValidSHA256(strings.Repeat("A", 64)) {
		t.Error("sha validation mismatch")
	}
	env := map[string]string{
		"PLAYOS_SAVES_MAX_BYTES":       "1024",
		"PLAYOS_SAVES_MAX_SLOTS":       "4",
		"PLAYOS_SAVES_MAX_TOTAL_BYTES": "2048",
	}
	l, err := ParseLimits(func(k string) string { return env[k] })
	if err != nil || l.MaxBytes != 1024 || l.MaxSlots != 4 || l.MaxTotalBytes != 2048 {
		t.Fatalf("ParseLimits = %+v, %v", l, err)
	}
	bad := []map[string]string{
		{"PLAYOS_SAVES_MAX_BYTES": "x"},
		{"PLAYOS_SAVES_MAX_BYTES": "0"},
		{"PLAYOS_SAVES_MAX_SLOTS": "999"},
		{"PLAYOS_SAVES_MAX_BYTES": "4096", "PLAYOS_SAVES_MAX_TOTAL_BYTES": "1024"},
	}
	for _, e := range bad {
		if _, err := ParseLimits(func(k string) string { return e[k] }); err == nil {
			t.Errorf("ParseLimits(%v) accepted invalid limits", e)
		}
	}
}

func TestHandlersSaves(t *testing.T) {
	signer := newTestSigner(t, "k1")
	jwks := newJWKS(t, signer)
	verifier := testVerifier(t, jwks.URL)
	store := newMemStore()
	srv := NewServer(store, verifier, cloudsvc.NewRateLimiter(1000, false), DefaultLimits())
	now := time.Now()
	token := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-1", "saves", now))

	if rec := doReq(srv, "GET", "/healthz", "", ""); rec.Code != 200 {
		t.Fatalf("healthz: %d", rec.Code)
	}
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game", "", ""); rec.Code != 401 {
		t.Fatalf("missing ticket: %d", rec.Code)
	}
	wrongAud := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-1", "leaderboards", now))
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game", "", wrongAud); rec.Code != 401 {
		t.Fatalf("wrong audience: %d %s", rec.Code, rec.Body.String())
	}
	unknownTenant := signer.sign(t, ticketClaims("bogus", "com.example.game", "acct-1", "saves", now))
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game", "", unknownTenant); rec.Code != 401 {
		t.Fatalf("unknown tenant: %d", rec.Code)
	}
	if rec := doReq(srv, "GET", "/api/v1/saves/com.other.game", "", token); rec.Code != 403 {
		t.Fatalf("path title mismatch: %d", rec.Code)
	}

	// Upload v1, list, download.
	rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", uploadBody(0, "hello"), token)
	if rec.Code != 200 {
		t.Fatalf("upload v1: %d %s", rec.Code, rec.Body.String())
	}
	var meta Meta
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil || meta.Version != 1 || meta.Size != 5 || meta.Slot != "autosave" {
		t.Fatalf("upload meta = %+v err=%v", meta, err)
	}
	rec = doReq(srv, "GET", "/api/v1/saves/com.example.game", "", token)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"count":1`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(srv, "GET", "/api/v1/saves/com.example.game/autosave", "", token)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"payload_base64":"aGVsbG8="`) {
		t.Fatalf("download: %d %s", rec.Code, rec.Body.String())
	}

	// Stale base -> 409 conflict with current metadata.
	rec = doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", uploadBody(0, "world"), token)
	if rec.Code != 409 || errCode(t, rec) != "conflict" || !strings.Contains(rec.Body.String(), `"version":1`) {
		t.Fatalf("conflict: %d %s", rec.Code, rec.Body.String())
	}
	// Correct base increments version.
	rec = doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", uploadBody(1, "world"), token)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"version":2`) {
		t.Fatalf("upload v2: %d %s", rec.Code, rec.Body.String())
	}

	// Validation errors.
	badBody := `{"base_version":2,"sha256":"` + strings.Repeat("0", 64) + `","payload_base64":"d29ybGQ="}`
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", badBody, token); rec.Code != 400 || errCode(t, rec) != "checksum_mismatch" {
		t.Fatalf("checksum mismatch: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", `{"sha256":"x","payload_base64":""}`, token); rec.Code != 400 {
		t.Fatalf("missing base_version: %d", rec.Code)
	}
	invalid64 := `{"base_version":2,"sha256":"` + strings.Repeat("a", 64) + `","payload_base64":"!!!"}`
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", invalid64, token); rec.Code != 400 {
		t.Fatalf("invalid base64: %d", rec.Code)
	}
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/Bad_Slot", uploadBody(0, "x"), token); rec.Code != 400 {
		t.Fatalf("invalid slot: %d", rec.Code)
	}
	extraField := `{"base_version":2,"sha256":"` + shaHex([]byte("world")) + `","payload_base64":"d29ybGQ=","extra":1}`
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/autosave", extraField, token); rec.Code != 400 {
		t.Fatalf("unknown field: %d", rec.Code)
	}

	// Tenant and account isolation.
	t2 := signer.sign(t, ticketClaims("tenant2", "com.example.game", "acct-1", "saves", now))
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game", "", t2); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("tenant isolation list: %d %s", rec.Code, rec.Body.String())
	}
	acct2 := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-2", "saves", now))
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game/autosave", "", acct2); rec.Code != 404 {
		t.Fatalf("account isolation download: %d", rec.Code)
	}

	// Delete conflict / success / idempotent.
	if rec := doReq(srv, "DELETE", "/api/v1/saves/com.example.game/autosave?base_version=1", "", token); rec.Code != 409 || errCode(t, rec) != "conflict" {
		t.Fatalf("delete conflict: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(srv, "DELETE", "/api/v1/saves/com.example.game/autosave?base_version=2", "", token); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(srv, "DELETE", "/api/v1/saves/com.example.game/autosave", "", token); rec.Code != 204 {
		t.Fatalf("delete absent: %d", rec.Code)
	}
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game/autosave", "", token); rec.Code != 404 {
		t.Fatalf("download deleted: %d", rec.Code)
	}
}

func TestQuotaAndLimits(t *testing.T) {
	signer := newTestSigner(t, "k1")
	verifier := testVerifier(t, newJWKS(t, signer).URL)
	store := newMemStore()
	// max 8 bytes, 1 slot, total 8.
	limits := Limits{MaxBytes: 8, MaxSlots: 1, MaxTotalBytes: 8}
	srv := NewServer(store, verifier, nil, limits)
	now := time.Now()
	token := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-1", "saves", now))

	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/big", uploadBody(0, "123456789"), token); rec.Code != 413 || errCode(t, rec) != "too_large" {
		t.Fatalf("too large: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/one", uploadBody(0, "12345678"), token); rec.Code != 200 {
		t.Fatalf("first slot: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/two", uploadBody(0, "x"), token); rec.Code != 409 || errCode(t, rec) != "quota_exceeded" {
		t.Fatalf("slot quota: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRateLimit(t *testing.T) {
	signer := newTestSigner(t, "k1")
	verifier := testVerifier(t, newJWKS(t, signer).URL)
	store := newMemStore()
	srv := NewServer(store, verifier, cloudsvc.NewRateLimiter(1, false), DefaultLimits())
	now := time.Now()
	token := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-1", "saves", now))
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/s1", uploadBody(0, "a"), token); rec.Code != 200 {
		t.Fatalf("first write: %d", rec.Code)
	}
	if rec := doReq(srv, "PUT", "/api/v1/saves/com.example.game/s2", uploadBody(0, "b"), token); rec.Code != 429 || errCode(t, rec) != "rate_limited" {
		t.Fatalf("rate limit: %d %s", rec.Code, rec.Body.String())
	}
	// Reads are not rate-limited.
	if rec := doReq(srv, "GET", "/api/v1/saves/com.example.game", "", token); rec.Code != 200 {
		t.Fatalf("read after limit: %d", rec.Code)
	}
}

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := os.Getenv("PLAYOS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PLAYOS_TEST_DATABASE_URL not set; SQL store integration skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := cloudsvc.RunMigrations(ctx, db, savesmigrations.Files); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM save_slots"); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(db)
	limits := Limits{MaxBytes: 16, MaxSlots: 2, MaxTotalBytes: 24}
	now := time.Now()

	sha1 := shaHex([]byte("hello"))
	meta, err := store.Put(ctx, "playos", "com.example.game", "acct-1", "auto", 0, sha1, []byte("hello"), limits, now)
	if err != nil || meta.Version != 1 || meta.Size != 5 {
		t.Fatalf("put v1 = %+v err=%v", meta, err)
	}
	if _, err := store.Put(ctx, "playos", "com.example.game", "acct-1", "auto", 0, sha1, []byte("hello"), limits, now); err == nil {
		t.Fatal("expected conflict error")
	} else {
		var ce *ConflictError
		if !errors.As(err, &ce) || ce.Current == nil || ce.Current.Version != 1 {
			t.Fatalf("conflict err = %v", err)
		}
	}
	meta2, err := store.Put(ctx, "playos", "com.example.game", "acct-1", "auto", 1, shaHex([]byte("world!!")), []byte("world!!"), limits, now)
	if err != nil || meta2.Version != 2 {
		t.Fatalf("put v2 = %+v err=%v", meta2, err)
	}
	got, payload, err := store.Get(ctx, "playos", "com.example.game", "acct-1", "auto")
	if err != nil || got.Version != 2 || string(payload) != "world!!" {
		t.Fatalf("get = %+v %q err=%v", got, string(payload), err)
	}
	if _, err := store.Put(ctx, "playos", "com.example.game", "acct-1", "second", 0, sha1, []byte("hello"), limits, now); err != nil {
		t.Fatalf("put second err=%v", err)
	}
	if _, err := store.Put(ctx, "playos", "com.example.game", "acct-1", "third", 0, sha1, []byte("hello"), limits, now); !errors.Is(err, ErrQuota) {
		t.Fatalf("expected quota error, got %v", err)
	}
	metas, total, err := store.List(ctx, "playos", "com.example.game", "acct-1")
	if err != nil || len(metas) != 2 || total != 12 {
		t.Fatalf("list = %+v total=%d err=%v", metas, total, err)
	}
	if _, _, err := store.Get(ctx, "tenant2", "com.example.game", "acct-1", "auto"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tenant isolation err=%v", err)
	}
	if err := store.Delete(ctx, "playos", "com.example.game", "acct-1", "auto", 1); err == nil {
		t.Fatal("expected delete conflict")
	}
	if err := store.Delete(ctx, "playos", "com.example.game", "acct-1", "auto", 2); err != nil {
		t.Fatalf("delete err=%v", err)
	}
	if err := store.Delete(ctx, "playos", "com.example.game", "acct-1", "auto", 0); err != nil {
		t.Fatalf("delete absent err=%v", err)
	}
	_ = fmt.Sprintf
}
