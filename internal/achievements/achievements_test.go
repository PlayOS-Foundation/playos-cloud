// SPDX-License-Identifier: AGPL-3.0-only

package achievements

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	achmigrations "github.com/PlayOS-Foundation/playos-cloud/internal/achievements/migrations"
	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
)

type testSigner struct {
	kid  string
	seed []byte
	pub  ed25519.PublicKey
}

func newTestSigner(t *testing.T, kid string) testSigner {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 5 + len(kid))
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
		ServiceName: "achievements", TicketIssuer: "https://auth.example.test", TicketJWKSURL: jwksURL,
		Tenants: map[string]string{"playos": "https://auth.example.test/realms/playos", "tenant2": "https://auth.example.test/realms/tenant2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func ticketClaims(tenant, title, sub string, now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://auth.example.test", "sub": sub, "aud": "achievements",
		"tenant": tenant, "title": title, "iat": now.Unix(),
		"exp": now.Add(300 * time.Second).Unix(), "jti": "jti-" + sub,
	}
}

func manifestJSON(t *testing.T, title string, items ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"id": title, "achievements": items})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseManifestValidation(t *testing.T) {
	good := manifestJSON(t, "com.example.game",
		map[string]any{"id": "first-boss", "name": "First boss", "description": "Defeat boss", "icon": "assets/trophies/boss.png", "points": 10, "target": 1},
		map[string]any{"id": "collector", "name": "Collector", "hidden": true, "points": 25, "target": 100})
	defs, err := ParseManifest("com.example.game", good)
	if err != nil || len(defs) != 2 || defs[0].ID != "first-boss" || !defs[1].Hidden || defs[1].Points != 25 {
		t.Fatalf("defs=%+v err=%v", defs, err)
	}
	// Missing points/target are accepted with defaults (points 0, target 1):
	// older published manifests omit them and the server defaults them (S136).
	defaults, err := ParseManifest("com.example.game", []byte(`{"achievements":[{"id":"a","name":"A"}]}`))
	if err != nil || len(defaults) != 1 || defaults[0].Points != 0 || defaults[0].Target != 1 {
		t.Fatalf("missing points/target defaults: defs=%+v err=%v", defaults, err)
	}
	noTarget, err := ParseManifest("com.example.game", []byte(`{"achievements":[{"id":"a","name":"A","points":10}]}`))
	if err != nil || len(noTarget) != 1 || noTarget[0].Points != 10 || noTarget[0].Target != 1 {
		t.Fatalf("missing target default: defs=%+v err=%v", noTarget, err)
	}
	noPoints, err := ParseManifest("com.example.game", []byte(`{"achievements":[{"id":"a","name":"A","target":100}]}`))
	if err != nil || len(noPoints) != 1 || noPoints[0].Points != 0 || noPoints[0].Target != 100 {
		t.Fatalf("missing points default: defs=%+v err=%v", noPoints, err)
	}
	bad := []struct {
		name string
		data []byte
	}{
		{"bad json", []byte("{")},
		{"id mismatch", manifestJSON(t, "other.game", map[string]any{"id": "a", "name": "A", "points": 1, "target": 1})},
		{"negative points", manifestJSON(t, "com.example.game", map[string]any{"id": "a", "name": "A", "points": -1, "target": 1})},
		{"zero target", manifestJSON(t, "com.example.game", map[string]any{"id": "a", "name": "A", "points": 1, "target": 0})},
		{"bad icon", manifestJSON(t, "com.example.game", map[string]any{"id": "a", "name": "A", "icon": "/abs.png", "points": 1, "target": 1})},
		{"traversal icon", manifestJSON(t, "com.example.game", map[string]any{"id": "a", "name": "A", "icon": "../x.png", "points": 1, "target": 1})},
		{"duplicate id", manifestJSON(t, "com.example.game",
			map[string]any{"id": "a", "name": "A", "points": 1, "target": 1},
			map[string]any{"id": "a", "name": "B", "points": 1, "target": 1})},
		{"too many", func() []byte {
			items := make([]map[string]any, 0, MaxAchievementsPerTitle+1)
			for i := 0; i < MaxAchievementsPerTitle+1; i++ {
				items = append(items, map[string]any{"id": fmt.Sprintf("a%d", i), "name": "A", "points": 1, "target": 1})
			}
			return manifestJSON(t, "com.example.game", items...)
		}()},
	}
	for _, tc := range bad {
		if _, err := ParseManifest("com.example.game", tc.data); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	d := Definition{Title: "t", ID: "a", Name: "A", Points: 1, Target: 10}
	for _, v := range []float64{-1, 11} {
		if err := ValidateProgress(d, v); err == nil {
			t.Fatalf("progress %v accepted", v)
		}
	}
	if err := ValidateProgress(d, 10); err != nil {
		t.Fatal(err)
	}
}

type memStore struct {
	mu       sync.Mutex
	defs     map[string]Definition
	progress map[string]float64
	unlocks  map[string]time.Time
}

func newMemStore() *memStore {
	return &memStore{defs: make(map[string]Definition), progress: make(map[string]float64), unlocks: make(map[string]time.Time)}
}
func defKey(tenant, title, id string) string { return tenant + "\x00" + title + "\x00" + id }
func userKey(tenant, title, id, acct string) string {
	return tenant + "\x00" + title + "\x00" + id + "\x00" + acct
}
func (m *memStore) Ping(context.Context) error { return nil }
func (m *memStore) UpsertDefinitions(_ context.Context, tenant, title string, defs []Definition) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range defs {
		d.Tenant, d.Title = tenant, title
		if err := ValidateDefinition(d); err != nil {
			return 0, err
		}
		m.defs[defKey(tenant, title, d.ID)] = d
	}
	return len(defs), nil
}
func (m *memStore) ListStates(_ context.Context, tenant, title, acct string) ([]State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]State, 0)
	for _, d := range m.defs {
		if d.Tenant != tenant || d.Title != title {
			continue
		}
		st := State{Definition: d, Progress: m.progress[userKey(tenant, title, d.ID, acct)]}
		if at, ok := m.unlocks[userKey(tenant, title, d.ID, acct)]; ok {
			st.Unlocked = true
			t := at
			st.UnlockedAt = &t
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Definition.ID < out[j].Definition.ID })
	return out, nil
}
func (m *memStore) GetDefinition(_ context.Context, tenant, title, id string) (Definition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.defs[defKey(tenant, title, id)]
	if !ok {
		return Definition{}, ErrDefinitionNotFound
	}
	return d, nil
}
func (m *memStore) Unlock(_ context.Context, d Definition, acct string, now time.Time) (UnlockResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uk := userKey(d.Tenant, d.Title, d.ID, acct)
	at, existed := m.unlocks[uk]
	if !existed {
		m.unlocks[uk] = now
		at = now
	}
	total := 0
	for _, def := range m.defs {
		if def.Tenant != d.Tenant || def.Title != d.Title {
			continue
		}
		if _, ok := m.unlocks[userKey(d.Tenant, d.Title, def.ID, acct)]; ok {
			total += def.Points
		}
	}
	return UnlockResult{Unlocked: true, FirstTime: !existed, UnlockedAt: at, Points: d.Points, TotalPoints: total}, nil
}
func (m *memStore) Progress(_ context.Context, d Definition, acct string, value float64, now time.Time) (ProgressResult, error) {
	if err := ValidateProgress(d, value); err != nil {
		return ProgressResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pk := userKey(d.Tenant, d.Title, d.ID, acct)
	if value > m.progress[pk] {
		m.progress[pk] = value
	}
	_, unlocked := m.unlocks[pk]
	return ProgressResult{Progress: m.progress[pk], Target: d.Target, Unlocked: unlocked}, nil
}

func TestHandlersAchievements(t *testing.T) {
	signer := newTestSigner(t, "k1")
	jwks := newJWKS(t, signer)
	verifier := testVerifier(t, jwks.URL)
	store := newMemStore()
	ctx := context.Background()
	defs, err := ParseManifest("com.example.game", manifestJSON(t, "com.example.game",
		map[string]any{"id": "first-boss", "name": "First boss", "description": "Defeat boss", "points": 10, "target": 1},
		map[string]any{"id": "collector", "name": "Collector", "description": "Collect", "hidden": true, "points": 25, "target": 100}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertDefinitions(ctx, "playos", "com.example.game", defs); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertDefinitions(ctx, "tenant2", "com.example.game", defs); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, verifier, cloudsvc.NewRateLimiter(1000, false))
	now := time.Now()
	ticket := signer.sign(t, ticketClaims("playos", "com.example.game", "acct-1", now))

	do := func(method, path, body, tk string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://svc"+path, strings.NewReader(body))
		if tk != "" {
			req.Header.Set("Authorization", "Bearer "+tk)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// list: hidden locked entry masked.
	rec := do(http.MethodGet, "/api/v1/achievements/com.example.game", "", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"first-boss"`) || !strings.Contains(rec.Body.String(), `"name":null`) {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	// missing ticket / wrong title / wrong audience / unknown
	if rec := do(http.MethodGet, "/api/v1/achievements/com.example.game", "", ""); rec.Code != 401 {
		t.Fatalf("missing ticket status=%d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/v1/achievements/com.other", "", ticket); rec.Code != 403 {
		t.Fatalf("wrong title status=%d", rec.Code)
	}
	badClaims := ticketClaims("playos", "com.example.game", "acct-1", now)
	badClaims["aud"] = "leaderboards"
	if rec := do(http.MethodGet, "/api/v1/achievements/com.example.game", "", signer.sign(t, badClaims)); rec.Code != 401 {
		t.Fatalf("wrong aud status=%d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/v1/achievements/com.example.game/nope/unlock", "{}", ticket); rec.Code != 404 || !strings.Contains(rec.Body.String(), `"unknown_achievement"`) {
		t.Fatalf("unknown achievement status=%d body=%s", rec.Code, rec.Body.String())
	}
	// unlock twice -> idempotent, total points = 10
	rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/first-boss/unlock", "", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"first_time":true`) || !strings.Contains(rec.Body.String(), `"total_points":10`) {
		t.Fatalf("unlock1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/first-boss/unlock", "{}", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"first_time":false`) || !strings.Contains(rec.Body.String(), `"total_points":10`) {
		t.Fatalf("unlock2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	// progress monotonic and bounded
	rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/collector/progress", `{"value":50}`, ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"progress":50`) || !strings.Contains(rec.Body.String(), `"unlocked":false`) {
		t.Fatalf("progress1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/collector/progress", `{"value":20}`, ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"progress":50`) {
		t.Fatalf("progress regression status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{"value":101}`, `{"value":-1}`, `{}`, `{"value":"x"}`, `{"value":10,"extra":1}`} {
		rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/collector/progress", body, ticket)
		if rec.Code != 400 {
			t.Fatalf("bad progress %q status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}
	// unlock hidden -> list unmasks it
	rec = do(http.MethodPost, "/api/v1/achievements/com.example.game/collector/unlock", "{}", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total_points":35`) {
		t.Fatalf("unlock hidden status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/v1/achievements/com.example.game", "", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"Collector"`) {
		t.Fatalf("list after unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
	// tenant isolation
	t2 := signer.sign(t, ticketClaims("tenant2", "com.example.game", "acct-1", now))
	rec = do(http.MethodGet, "/api/v1/achievements/com.example.game", "", t2)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"unlocked":true`) {
		t.Fatalf("tenant2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	// unknown title
	t3 := signer.sign(t, ticketClaims("playos", "com.other", "acct-1", now))
	rec = do(http.MethodGet, "/api/v1/achievements/com.other", "", t3)
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"unknown_title"`) {
		t.Fatalf("unknown title status=%d body=%s", rec.Code, rec.Body.String())
	}
	// rate limit
	limited := NewServer(store, verifier, cloudsvc.NewRateLimiter(1, false))
	mk := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://svc/api/v1/achievements/com.example.game/first-boss/unlock", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+ticket)
		rec := httptest.NewRecorder()
		limited.ServeHTTP(rec, req)
		return rec
	}
	if r1, r2 := mk(), mk(); r1.Code != 200 || r2.Code != 429 {
		t.Fatalf("rate limit %d/%d", r1.Code, r2.Code)
	}
}

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := os.Getenv("PLAYOS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PLAYOS_TEST_DATABASE_URL not set; SQL store integration skipped")
	}
	ctx := context.Background()
	db, err := cloudsvc.OpenDB(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := cloudsvc.RunMigrations(ctx, db, achmigrations.Files); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE achievement_unlocks, achievement_progress, achievement_defs`); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(db)
	defs := []Definition{
		{Title: "com.example.game", ID: "first-boss", Name: "First boss", Description: "Defeat", Icon: "assets/a.png", Points: 10, Target: 1},
		{Title: "com.example.game", ID: "collector", Name: "Collector", Hidden: true, Points: 25, Target: 100},
	}
	for _, tenant := range []string{"playos", "tenant2"} {
		if _, err := store.UpsertDefinitions(ctx, tenant, "com.example.game", defs); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1800000000, 0)
	d0 := defs[0]
	d0.Tenant, d0.Title = "playos", "com.example.game"
	r, err := store.Unlock(ctx, d0, "acct-1", now)
	if err != nil || !r.FirstTime || r.Points != 10 || r.TotalPoints != 10 || !r.UnlockedAt.Equal(now) {
		t.Fatalf("unlock = %+v err=%v", r, err)
	}
	r, err = store.Unlock(ctx, d0, "acct-1", now.Add(time.Hour))
	if err != nil || r.FirstTime || r.TotalPoints != 10 || !r.UnlockedAt.Equal(now) {
		t.Fatalf("repeat unlock = %+v err=%v", r, err)
	}
	// Concurrent unlock on a second achievement: exactly one first_time.
	d1 := defs[1]
	d1.Tenant, d1.Title = "playos", "com.example.game"
	const n = 8
	firsts := make(chan bool, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			res, err := store.Unlock(ctx, d1, "acct-2", now.Add(time.Minute))
			if err != nil {
				errs <- err
				return
			}
			firsts <- res.FirstTime
		}()
	}
	firstCount := 0
	for i := 0; i < n; i++ {
		select {
		case err := <-errs:
			t.Fatal(err)
		case first := <-firsts:
			if first {
				firstCount++
			}
		}
	}
	if firstCount != 1 {
		t.Fatalf("concurrent first_time count = %d", firstCount)
	}
	// Progress high-water mark.
	p1, err := store.Progress(ctx, d1, "acct-1", 50, now)
	if err != nil || p1.Progress != 50 || p1.Unlocked {
		t.Fatalf("progress1 = %+v err=%v", p1, err)
	}
	p2, err := store.Progress(ctx, d1, "acct-1", 10, now.Add(time.Second))
	if err != nil || p2.Progress != 50 {
		t.Fatalf("progress regression = %+v err=%v", p2, err)
	}
	// List states: hidden mask is applied at DTO layer; store returns raw.
	states, err := store.ListStates(ctx, "playos", "com.example.game", "acct-1")
	if err != nil || len(states) != 2 {
		t.Fatalf("states = %+v err=%v", states, err)
	}
	for _, st := range states {
		if st.Definition.ID == "first-boss" && (!st.Unlocked || st.UnlockedAt == nil) {
			t.Fatalf("first-boss state = %+v", st)
		}
		if st.Definition.ID == "collector" && st.Progress != 50 {
			t.Fatalf("collector state = %+v", st)
		}
	}
	// Tenant isolation: tenant2 account has no unlocks/progress.
	states2, err := store.ListStates(ctx, "tenant2", "com.example.game", "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range states2 {
		if st.Unlocked || st.Progress != 0 || st.UnlockedAt != nil {
			t.Fatalf("tenant2 leaked state = %+v", st)
		}
	}
}

