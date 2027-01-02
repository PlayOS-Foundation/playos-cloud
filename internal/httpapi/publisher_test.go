// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/publisher"
)

type fakeGranter struct {
	calls []string
	err   error
}

func (g *fakeGranter) GrantRealmRole(_ context.Context, userID, role string) error {
	g.calls = append(g.calls, userID+":"+role)
	if g.err != nil {
		return g.err
	}
	return nil
}

func playerClaims(t *testing.T, f *fixture, sub, username string, roles ...string) string {
	t.Helper()
	c := f.validClaims()
	c["sub"] = sub
	c["preferred_username"] = username
	c["email"] = username + "@example.com"
	c["azp"] = "playos-web"
	if len(roles) == 0 {
		roles = []string{"player"}
	}
	c["realm_access"] = map[string]any{"roles": roles}
	return f.token(t, c)
}

func TestPublisherApplicationFlow(t *testing.T) {
	f := newFixture(t)
	store := publisher.NewMemoryStore()
	granter := &fakeGranter{}
	f.server.SetPublisher(store, granter)
	player := playerClaims(t, f, "sub-alice", "alice")
	player2 := playerClaims(t, f, "sub-bob", "bob")
	admin := playerClaims(t, f, "sub-admin", "admin1", "admin")
	pub := playerClaims(t, f, "sub-pub", "pub1", "publisher")

	// Unauthenticated -> 401.
	if rec := do(f.server, "GET", "/api/v1/publisher/application", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d", rec.Code)
	}
	// Own status: no application yet.
	rec := do(f.server, "GET", "/api/v1/publisher/application", player, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"none"`) || !strings.Contains(rec.Body.String(), `"application":null`) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Already publisher gets 409 on apply and role=publisher on status.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications", pub, `{"publisher_name":"Pub","reason":"I ship games"}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already_publisher") {
		t.Fatalf("publisher apply status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(f.server, "GET", "/api/v1/publisher/application", pub, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"publisher"`) {
		t.Fatalf("pub status body=%s", rec.Body.String())
	}
	// Validation failures.
	for _, bad := range []string{
		`{"publisher_name":"A","reason":"long enough reason"}`,
		`{"publisher_name":"Alice Studio","website":"http://example.com","reason":"long enough reason"}`,
		`{"publisher_name":"Alice Studio","reason":"short"}`,
		`{"publisher_name":"Alice Studio","reason":"long enough reason","extra":1}`,
		`not-json`,
	} {
		if rec := do(f.server, "POST", "/api/v1/publisher/applications", player, bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status=%d resp=%s", bad, rec.Code, rec.Body.String())
		}
	}
	// Valid application.
	rec = do(f.server, "POST", "/api/v1/publisher/applications", player,
		`{"publisher_name":"Alice Studio","website":"https://alice.example","reason":"I build handheld games"}`)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Duplicate pending application -> 409.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications", player,
		`{"publisher_name":"Alice Studio","reason":"I build handheld games"}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "application_pending") {
		t.Fatalf("duplicate status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Own status shows pending application.
	rec = do(f.server, "GET", "/api/v1/publisher/application", player, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"pending"`) || !strings.Contains(rec.Body.String(), "Alice Studio") {
		t.Fatalf("own status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Non-admin cannot list or decide.
	if rec := do(f.server, "GET", "/api/v1/publisher/applications?status=pending", player, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("player list status=%d", rec.Code)
	}
	if rec := do(f.server, "POST", "/api/v1/publisher/applications/1/approve", player, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("player approve status=%d", rec.Code)
	}
	// Admin lists pending applications.
	rec = do(f.server, "GET", "/api/v1/publisher/applications?status=pending", admin, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Alice Studio") || !strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("admin list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(f.server, "GET", "/api/v1/publisher/applications?status=bogus", admin, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad status filter=%d", rec.Code)
	}
	// Role grant failure leaves it pending and is audited.
	granter.err = errors.New("keycloak offline")
	rec = do(f.server, "POST", "/api/v1/publisher/applications/1/approve", admin, "")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "role_grant_failed") {
		t.Fatalf("grant failure status=%d body=%s", rec.Code, rec.Body.String())
	}
	if app, _ := store.Get(context.Background(), "playos", 1); app == nil || app.Status != publisher.StatusPending {
		t.Fatalf("app after failed grant = %+v", app)
	}
	// Successful approve grants the publisher role.
	granter.err = nil
	rec = do(f.server, "POST", "/api/v1/publisher/applications/1/approve", admin, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"approved"`) {
		t.Fatalf("approve status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(granter.calls) != 2 || granter.calls[1] != "sub-alice:publisher" {
		t.Fatalf("granter calls = %v", granter.calls)
	}
	// Idempotent approve does not grant again.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications/1/approve", admin, ""); rec.Code != http.StatusOK {
		t.Fatalf("idempotent approve status=%d", rec.Code)
	}
	if len(granter.calls) != 2 {
		t.Fatalf("idempotent approve re-granted: %v", granter.calls)
	}
	// Approved application cannot be rejected.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications/1/reject", admin, `{"reason":"no"}`); rec.Code != http.StatusConflict {
		t.Fatalf("reject approved status=%d", rec.Code)
	}
	// Bob applies and is rejected with a reason; he can re-apply.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications", player2, `{"publisher_name":"Bob Games","reason":"I want to publish a game"}`); rec.Code != http.StatusCreated {
		t.Fatalf("bob apply status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(f.server, "POST", "/api/v1/publisher/applications/2/reject", admin, `{"reason":"missing tax id"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"rejected"`) || !strings.Contains(rec.Body.String(), "missing tax id") {
		t.Fatalf("reject status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(f.server, "GET", "/api/v1/publisher/application", player2, ""); !strings.Contains(rec.Body.String(), "missing tax id") {
		t.Fatalf("rejected status body=%s", rec.Body.String())
	}
	if rec := do(f.server, "POST", "/api/v1/publisher/applications", player2, `{"publisher_name":"Bob Games","reason":"I fixed the application"}`); rec.Code != http.StatusCreated {
		t.Fatalf("reapply status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Unknown application -> 404; bad reason -> 400.
	if rec := do(f.server, "POST", "/api/v1/publisher/applications/999/approve", admin, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing app approve status=%d", rec.Code)
	}
	if rec := do(f.server, "POST", "/api/v1/publisher/applications/3/reject", admin, `{"reason":"`+strings.Repeat("x", 501)+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long reject reason status=%d", rec.Code)
	}
	// Audit trail.
	events := store.Events()
	joined := ""
	for _, ev := range events {
		joined += ev.Action + " "
	}
	for _, want := range []string{"submitted", "role_grant_failed", "approved", "rejected"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("audit missing %s: %s", want, joined)
		}
	}
}

func TestPublisherEndpointsUnsupportedWithoutStore(t *testing.T) {
	f := newFixture(t)
	tok := playerClaims(t, f, "sub-x", "x")
	if rec := do(f.server, "GET", "/api/v1/publisher/application", tok, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured status=%d", rec.Code)
	}
}

func TestAuthRoleParsing(t *testing.T) {
	f := newFixture(t)
	// Top-level roles claim (playos-cli/roles mapper style).
	c := f.validClaims()
	c["azp"] = "playos-cli"
	c["roles"] = []string{"publisher"}
	claims, err := f.server.validator.Validate(context.Background(), f.token(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if !claims.HasRole("publisher") || claims.HasRole("admin") {
		t.Fatalf("top-level roles = %v", claims.Roles)
	}
	// realm_access.roles claim, deduped.
	c["roles"] = nil
	c["realm_access"] = map[string]any{"roles": []string{"admin", "admin", "player"}}
	claims, err = f.server.validator.Validate(context.Background(), f.token(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if !claims.HasRole("admin") || len(claims.Roles) != 2 {
		t.Fatalf("realm_access roles = %v", claims.Roles)
	}
	// Expired nonce-free token still validates; expiry check sanity.
	c["exp"] = time.Now().Unix() - 3600
	if _, err := f.server.validator.Validate(context.Background(), f.token(t, c)); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestPublisherAdminListPaginationAndQuery(t *testing.T) {
	f := newFixture(t)
	store := publisher.NewMemoryStore()
	f.server.SetPublisher(store, &fakeGranter{})
	admin := playerClaims(t, f, "sub-admin", "admin1", "admin")

	// Create three pending applications from distinct users.
	for i, spec := range []struct{ sub, body string }{
		{"sub-alice", `{"publisher_name":"Alice Studio","website":"https://alice.example","reason":"I build handheld games"}`},
		{"sub-bob", `{"publisher_name":"Bob Workshop","website":"https://bob.example","reason":"I publish tools as well"}`},
		{"sub-carol", `{"publisher_name":"Carol Games","reason":"I make puzzle games too"}`},
	} {
		tok := playerClaims(t, f, spec.sub, "user"+string(rune('a'+i)))
		rec := do(f.server, "POST", "/api/v1/publisher/applications", tok, spec.body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	queryList := func(q string) []any {
		t.Helper()
		rec := do(f.server, "GET", "/api/v1/publisher/applications"+q, admin, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s status=%d body=%s", q, rec.Code, rec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		apps, _ := doc["applications"].([]any)
		if apps == nil {
			t.Fatalf("list %s missing applications array: %s", q, rec.Body.String())
		}
		return apps
	}

	if apps := queryList("?status=pending&query=bob"); len(apps) != 1 || apps[0].(map[string]any)["publisher_name"] != "Bob Workshop" {
		t.Fatalf("query name filter: %v", apps)
	}
	if apps := queryList("?status=pending&query=alice.example"); len(apps) != 1 || apps[0].(map[string]any)["publisher_name"] != "Alice Studio" {
		t.Fatalf("query website filter: %v", apps)
	}
	rec := do(f.server, "GET", "/api/v1/publisher/applications?status=pending&limit=1&offset=0", admin, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"offset":0`) || !strings.Contains(rec.Body.String(), `"limit":1`) {
		t.Fatalf("page response shape status=%d body=%s", rec.Code, rec.Body.String())
	}
	page1 := queryList("?status=pending&limit=1&offset=0")
	page2 := queryList("?status=pending&limit=1&offset=1")
	page3 := queryList("?status=pending&limit=1&offset=2")
	if len(page1) != 1 || len(page2) != 1 || len(page3) != 1 {
		t.Fatalf("pagination sizes: %v / %v / %v", page1, page2, page3)
	}
	names := map[string]bool{}
	for _, page := range [][]any{page1, page2, page3} {
		names[page[0].(map[string]any)["publisher_name"].(string)] = true
	}
	if len(names) != 3 {
		t.Fatalf("offset pages repeated entries: %v", names)
	}
	if apps := queryList("?status=pending&limit=10&offset=10"); len(apps) != 0 {
		t.Fatalf("offset past end: %v", apps)
	}
	for _, q := range []string{"?offset=-1", "?offset=abc", "?query=" + strings.Repeat("x", 101)} {
		if rec := do(f.server, "GET", "/api/v1/publisher/applications"+q, admin, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad list param %s status=%d", q, rec.Code)
		}
	}
}
