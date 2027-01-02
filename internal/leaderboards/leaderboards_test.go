// SPDX-License-Identifier: AGPL-3.0-only

package leaderboards

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
	lbmigrations "github.com/PlayOS-Foundation/playos-cloud/internal/leaderboards/migrations"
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
		seed[i] = byte(i + 3 + len(kid))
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
		ServiceName: "leaderboards", TicketIssuer: "https://auth.example.test", TicketJWKSURL: jwksURL,
		Tenants: map[string]string{
			"playos": "https://auth.example.test/realms/playos",
			"tenant2": "https://auth.example.test/realms/tenant2",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func ticketClaims(tenant, title, sub string, now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://auth.example.test", "sub": sub, "aud": "leaderboards",
		"tenant": tenant, "title": title, "iat": now.Unix(),
		"exp": now.Add(300 * time.Second).Unix(), "jti": "jti-" + sub,
	}
}

func manifestJSON(t *testing.T, title string, boards ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"id": title, "leaderboards": boards})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseManifestValidation(t *testing.T) {
	good := manifestJSON(t, "com.example.game",
		map[string]any{"id": "time", "name": "Time", "score_type": "duration_ms", "order": "lower", "min": 0, "max": 100000, "unit": "ms", "visibility": "public"},
		map[string]any{"id": "points", "name": "Points", "score_type": "integer", "order": "higher", "min": 0, "max": 1000000})
	defs, err := ParseManifest("com.example.game", good)
	if err != nil || len(defs) != 2 || defs[0].BoardID != "time" || defs[1].Visibility != "public" {
		t.Fatalf("defs=%+v err=%v", defs, err)
	}
	bad := []struct {
		name string
		data []byte
	}{
		{"bad json", []byte("{")},
		{"id mismatch", manifestJSON(t, "other.game", map[string]any{"id": "b", "name": "B", "score_type": "integer", "order": "higher", "min": 0, "max": 1})},
		{"bad order", manifestJSON(t, "com.example.game", map[string]any{"id": "b", "name": "B", "score_type": "integer", "order": "sideways", "min": 0, "max": 1})},
		{"bad score type", manifestJSON(t, "com.example.game", map[string]any{"id": "b", "name": "B", "score_type": "float", "order": "higher", "min": 0, "max": 1})},
		{"min > max", manifestJSON(t, "com.example.game", map[string]any{"id": "b", "name": "B", "score_type": "integer", "order": "higher", "min": 5, "max": 1})},
		{"missing max", []byte(`{"leaderboards":[{"id":"b","name":"B","score_type":"integer","order":"higher","min":0}]}`)},
		{"duplicate id", manifestJSON(t, "com.example.game",
			map[string]any{"id": "b", "name": "B", "score_type": "integer", "order": "higher", "min": 0, "max": 1},
			map[string]any{"id": "b", "name": "B2", "score_type": "integer", "order": "higher", "min": 0, "max": 1})},
		{"duration negative min", manifestJSON(t, "com.example.game", map[string]any{"id": "t", "name": "T", "score_type": "duration_ms", "order": "lower", "min": -1, "max": 1})},
		{"too many", func() []byte {
			b := make([]map[string]any, 0, MaxBoardsPerTitle+1)
			for i := 0; i < MaxBoardsPerTitle+1; i++ {
				b = append(b, map[string]any{"id": fmt.Sprintf("b%d", i), "name": "B", "score_type": "integer", "order": "higher", "min": 0, "max": 1})
			}
			return manifestJSON(t, "com.example.game", b...)
		}()},
	}
	for _, tc := range bad {
		if _, err := ParseManifest("com.example.game", tc.data); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	if _, err := ParseManifest("../bad", good); err == nil {
		t.Fatal("bad title accepted")
	}

	d := Definition{Title: "t", BoardID: "b", Name: "B", ScoreType: "integer", Order: "higher", Min: 0, Max: 10, Visibility: "public"}
	for _, score := range []float64{-1, 11, 1.5} {
		if err := ValidateScore(d, score); err == nil {
			t.Fatalf("score %v accepted", score)
		}
	}
	if err := ValidateScore(d, 10); err != nil {
		t.Fatal(err)
	}
	if err := ValidateScore(Definition{Title: "t", BoardID: "b", Name: "B", ScoreType: "decimal", Order: "lower", Min: 0, Max: 10, Visibility: "public"}, 1.25); err != nil {
		t.Fatal(err)
	}
}

// memStore is an in-memory Store for API tests.
type memStore struct {
	mu      sync.Mutex
	defs    map[string]Definition
	entries map[string]map[string]memEntry
}

type memEntry struct {
	score    float64
	metadata []byte
	achieved time.Time
}

func newMemStore() *memStore {
	return &memStore{defs: make(map[string]Definition), entries: make(map[string]map[string]memEntry)}
}

func memDefKey(tenant, title, board string) string { return tenant + "\x00" + title + "\x00" + board }

func (m *memStore) Ping(context.Context) error { return nil }

func (m *memStore) UpsertDefinitions(_ context.Context, tenant, title string, defs []Definition) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range defs {
		d.Tenant, d.Title = tenant, title
		if err := ValidateDefinition(d); err != nil {
			return 0, err
		}
		k := memDefKey(tenant, title, d.BoardID)
		if ex, ok := m.defs[k]; ok {
			if ex.ScoreType != d.ScoreType || ex.Order != d.Order || ex.Min != d.Min || ex.Max != d.Max {
				return 0, ErrDefinitionConflict
			}
		}
		m.defs[k] = d
	}
	return len(defs), nil
}

func (m *memStore) ListDefinitions(_ context.Context, tenant, title string) ([]Definition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Definition, 0)
	for _, d := range m.defs {
		if d.Tenant == tenant && d.Title == title {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BoardID < out[j].BoardID })
	return out, nil
}

func (m *memStore) GetDefinition(_ context.Context, tenant, title, board string) (Definition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.defs[memDefKey(tenant, title, board)]
	if !ok {
		return Definition{}, ErrDefinitionNotFound
	}
	return d, nil
}

func (m *memStore) ranked(def Definition) []struct {
	account string
	e       memEntry
} {
	em := m.entries[memDefKey(def.Tenant, def.Title, def.BoardID)]
	rows := make([]struct {
		account string
		e       memEntry
	}, 0, len(em))
	for a, e := range em {
		rows = append(rows, struct {
			account string
			e       memEntry
		}{a, e})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].e.score != rows[j].e.score {
			if def.Order == "lower" {
				return rows[i].e.score < rows[j].e.score
			}
			return rows[i].e.score > rows[j].e.score
		}
		if !rows[i].e.achieved.Equal(rows[j].e.achieved) {
			return rows[i].e.achieved.Before(rows[j].e.achieved)
		}
		return rows[i].account < rows[j].account
	})
	return rows
}

func (m *memStore) SubmitScore(_ context.Context, d Definition, accountID string, score float64, metadata []byte, now time.Time) (SubmitResult, error) {
	if err := ValidateScore(d, score); err != nil {
		return SubmitResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := memDefKey(d.Tenant, d.Title, d.BoardID)
	if m.entries[key] == nil {
		m.entries[key] = make(map[string]memEntry)
	}
	cur, exists := m.entries[key][accountID]
	improved := !exists || (d.Order == "higher" && score > cur.score) || (d.Order == "lower" && score < cur.score)
	if improved {
		m.entries[key][accountID] = memEntry{score: score, metadata: metadata, achieved: now}
	}
	best := m.entries[key][accountID]
	rank := 0
	for i, r := range m.ranked(d) {
		if r.account == accountID {
			rank = i + 1
			break
		}
	}
	return SubmitResult{Improved: improved, PersonalBest: best.score, Rank: rank, AchievedAt: best.achieved}, nil
}

func (m *memStore) Leaderboard(_ context.Context, d Definition, accountID string, limit int, around bool) (BoardView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.ranked(d)
	view := BoardView{Board: d, Total: len(rows), Entries: make([]Entry, 0)}
	meRank := 0
	for i, r := range rows {
		if r.account == accountID {
			meRank = i + 1
			view.Me = &Me{Rank: meRank, Score: r.e.score, AchievedAt: r.e.achieved}
			break
		}
	}
	lo, hi := 0, len(rows)
	if around && view.Me != nil {
		lo = meRank - 7 // 5 each side plus self, zero-based
		if lo < 0 {
			lo = 0
		}
		hi = meRank + 5
		if hi > len(rows) {
			hi = len(rows)
		}
	} else if !around {
		if limit < hi {
			hi = limit
		}
	} else if limit < hi {
		hi = limit
	}
	for i := lo; i < hi; i++ {
		view.Entries = append(view.Entries, Entry{
			Rank: i + 1, AccountID: rows[i].account, Score: rows[i].e.score,
			AchievedAt: rows[i].e.achieved, IsMe: rows[i].account == accountID,
		})
	}
	return view, nil
}

func TestHandlersLeaderboards(t *testing.T) {
	signer := newTestSigner(t, "k1")
	jwks := newJWKS(t, signer)
	verifier := testVerifier(t, jwks.URL)
	store := newMemStore()
	ctx := context.Background()
	defs, err := ParseManifest("com.example.game", manifestJSON(t, "com.example.game",
		map[string]any{"id": "points", "name": "Points", "score_type": "integer", "order": "higher", "min": 0, "max": 1000},
		map[string]any{"id": "time", "name": "Time", "score_type": "duration_ms", "order": "lower", "min": 0, "max": 60000}))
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

	do := func(method, path, rawBody string, tk string) *httptest.ResponseRecorder {
		var body *strings.Reader
		if rawBody != "" {
			body = strings.NewReader(rawBody)
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, "http://svc"+path, body)
		if tk != "" {
			req.Header.Set("Authorization", "Bearer "+tk)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// list definitions
	rec := do(http.MethodGet, "/api/v1/leaderboards/com.example.game", "", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"points"`) {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	// unknown title
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.other.game", "", signer.sign(t, ticketClaims("playos", "com.other.game", "acct-1", now)))
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"unknown_title"`) {
		t.Fatalf("unknown title status=%d body=%s", rec.Code, rec.Body.String())
	}
	// wrong title path -> 403
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.other.game", "", ticket)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"forbidden"`) {
		t.Fatalf("wrong title status=%d body=%s", rec.Code, rec.Body.String())
	}
	// missing ticket -> 401
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.example.game", "", "")
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"unauthenticated"`) {
		t.Fatalf("missing ticket status=%d body=%s", rec.Code, rec.Body.String())
	}
	// unknown board
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.example.game/nope", "", ticket)
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"unknown_board"`) {
		t.Fatalf("unknown board status=%d body=%s", rec.Code, rec.Body.String())
	}
	// submit higher, then worse
	rec = do(http.MethodPost, "/api/v1/leaderboards/com.example.game/points/scores", `{"score":100}`, ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"improved":true`) {
		t.Fatalf("submit1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/leaderboards/com.example.game/points/scores", `{"score":50}`, ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"improved":false`) || !strings.Contains(rec.Body.String(), `"personal_best":100`) {
		t.Fatalf("submit worse status=%d body=%s", rec.Code, rec.Body.String())
	}
	// lower board
	rec = do(http.MethodPost, "/api/v1/leaderboards/com.example.game/time/scores", `{"score":500}`, ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"improved":true`) {
		t.Fatalf("submit lower status=%d body=%s", rec.Code, rec.Body.String())
	}
	// invalid score + metadata
	for _, body := range []string{`{"score":1001}`, `{"score":1.5}`, `{"score":10,"metadata":"x"}`, `{"score":10,"metadata":` + `"` + strings.Repeat("a", 1100) + `"` + `}`} {
		rec = do(http.MethodPost, "/api/v1/leaderboards/com.example.game/points/scores", body, ticket)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"invalid_request"`) {
			t.Fatalf("bad submit %q status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}
	// read top + around + me
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.example.game/points?limit=10&around=1", "", ticket)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"is_me":true`) || !strings.Contains(rec.Body.String(), `"rank":1`) {
		t.Fatalf("read status=%d body=%s", rec.Code, rec.Body.String())
	}
	// second tenant sees no entries and cannot read playos entries
	t2ticket := signer.sign(t, ticketClaims("tenant2", "com.example.game", "acct-9", now))
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.example.game/points", "", t2ticket)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "acct-1") || !strings.Contains(rec.Body.String(), `"me":null`) {
		t.Fatalf("tenant2 read status=%d body=%s", rec.Code, rec.Body.String())
	}
	// wrong audience
	badClaims := ticketClaims("playos", "com.example.game", "acct-1", now)
	badClaims["aud"] = "achievements"
	rec = do(http.MethodGet, "/api/v1/leaderboards/com.example.game", "", signer.sign(t, badClaims))
	if rec.Code != 401 {
		t.Fatalf("wrong aud status=%d", rec.Code)
	}
	// rate limit
	limited := NewServer(store, verifier, cloudsvc.NewRateLimiter(1, false))
	req := httptest.NewRequest(http.MethodPost, "http://svc/api/v1/leaderboards/com.example.game/points/scores", strings.NewReader(`{"score":1}`))
	req.Header.Set("Authorization", "Bearer "+ticket)
	rec1 := httptest.NewRecorder()
	limited.ServeHTTP(rec1, req)
	req2 := httptest.NewRequest(http.MethodPost, "http://svc/api/v1/leaderboards/com.example.game/points/scores", strings.NewReader(`{"score":1}`))
	req2.Header.Set("Authorization", "Bearer "+ticket)
	rec2 := httptest.NewRecorder()
	limited.ServeHTTP(rec2, req2)
	if rec1.Code != 200 || rec2.Code != 429 || !strings.Contains(rec2.Body.String(), `"rate_limited"`) {
		t.Fatalf("rate limit codes %d/%d body=%s", rec1.Code, rec2.Code, rec2.Body.String())
	}
}

func TestTiesAndAround(t *testing.T) {
	def := Definition{Tenant: "playos", Title: "t", BoardID: "b", Name: "B", ScoreType: "integer", Order: "higher", Min: 0, Max: 100, Visibility: "public"}
	store := newMemStore()
	store.defs[memDefKey("playos", "t", "b")] = def
	now := time.Unix(1800000000, 0)
	accounts := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"}
	for i, acct := range accounts {
		if _, err := store.SubmitScore(context.Background(), def, acct, float64(50), []byte("{}"), now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	view, err := store.Leaderboard(context.Background(), def, "l", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if view.Me == nil || view.Me.Rank != 12 || len(view.Entries) != 7 {
		t.Fatalf("around view me=%+v entries=%d", view.Me, len(view.Entries))
	}
	if view.Entries[0].AccountID != "f" || view.Entries[len(view.Entries)-1].AccountID != "l" {
		t.Fatalf("around window = %+v", view.Entries)
	}
	// around with no personal entry returns top-N
	view, err = store.Leaderboard(context.Background(), def, "nobody", 3, true)
	if err != nil || view.Me != nil || len(view.Entries) != 3 || view.Entries[0].AccountID != "a" {
		t.Fatalf("no-me around = %+v err=%v", view, err)
	}
}

// TestPostgresStoreIntegration exercises the SQL implementation when a test DB is supplied.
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
	if err := cloudsvc.RunMigrations(ctx, db, lbmigrationsForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE leaderboard_entries, leaderboard_defs`); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(db)
	defs := []Definition{
		{Title: "com.example.game", BoardID: "points", Name: "Points", ScoreType: "integer", Order: "higher", Min: 0, Max: 1000, Visibility: "public"},
		{Title: "com.example.game", BoardID: "time", Name: "Time", ScoreType: "duration_ms", Order: "lower", Min: 0, Max: 60000, Visibility: "public"},
	}
	if _, err := store.UpsertDefinitions(ctx, "playos", "com.example.game", defs); err != nil {
		t.Fatal(err)
	}
	// Same import is idempotent; changed order conflicts.
	if _, err := store.UpsertDefinitions(ctx, "playos", "com.example.game", defs); err != nil {
		t.Fatal(err)
	}
	changed := append([]Definition(nil), defs...)
	changed[0].Order = "lower"
	if _, err := store.UpsertDefinitions(ctx, "playos", "com.example.game", changed[:1]); err == nil {
		t.Fatal("changed definition order accepted")
	}
	// Separate tenant definitions.
	if _, err := store.UpsertDefinitions(ctx, "tenant2", "com.example.game", defs); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	p := defs[0]
	p.Tenant = "playos"
	r, err := store.SubmitScore(ctx, p, "acct-1", 100, []byte(`{}`), now)
	if err != nil || !r.Improved || r.Rank != 1 {
		t.Fatalf("first submit = %+v err=%v", r, err)
	}
	r, err = store.SubmitScore(ctx, p, "acct-1", 50, []byte(`{}`), now.Add(time.Minute))
	if err != nil || r.Improved || r.PersonalBest != 100 || r.Rank != 1 {
		t.Fatalf("worse submit = %+v err=%v", r, err)
	}
	if _, err := store.SubmitScore(ctx, p, "acct-2", 100, []byte(`{}`), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SubmitScore(ctx, p, "acct-3", 90, []byte(`{}`), now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	view, err := store.Leaderboard(ctx, p, "acct-3", 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if view.Total != 3 || len(view.Entries) != 3 || view.Entries[0].AccountID != "acct-1" || view.Entries[1].AccountID != "acct-2" || view.Entries[2].AccountID != "acct-3" {
		t.Fatalf("tie ordering = %+v", view.Entries)
	}
	if view.Me == nil || view.Me.Rank != 3 {
		t.Fatalf("me = %+v", view.Me)
	}
	view, err = store.Leaderboard(ctx, p, "acct-3", 10, true)
	if err != nil || len(view.Entries) != 3 || view.Me == nil || view.Me.Rank != 3 {
		t.Fatalf("around = %+v err=%v", view, err)
	}
	// Lower board.
	lower := defs[1]
	lower.Tenant = "playos"
	r, err = store.SubmitScore(ctx, lower, "acct-1", 500, []byte(`{}`), now)
	if err != nil || !r.Improved {
		t.Fatal(err)
	}
	r, err = store.SubmitScore(ctx, lower, "acct-1", 600, []byte(`{}`), now.Add(time.Second))
	if err != nil || r.Improved || r.PersonalBest != 500 {
		t.Fatalf("lower worse = %+v err=%v", r, err)
	}
	// Tenant isolation: tenant2 has no entries.
	view, err = store.Leaderboard(ctx, Definition{Tenant: "tenant2", Title: "com.example.game", BoardID: "points", Name: "Points", ScoreType: "integer", Order: "higher", Min: 0, Max: 1000, Visibility: "public"}, "acct-1", 10, false)
	if err != nil || view.Total != 0 || len(view.Entries) != 0 {
		t.Fatalf("tenant2 view = %+v err=%v", view, err)
	}
}

func lbmigrationsForTest() fs.FS { return lbmigrations.Files }
