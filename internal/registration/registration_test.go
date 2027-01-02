// SPDX-License-Identifier: AGPL-3.0-only

package registration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestValidate(t *testing.T) {
	good, err := Validate(Request{Email: " You@Example.COM ", Username: "Nikmes", Password: "1234567890"})
	if err != nil {
		t.Fatal(err)
	}
	if good.Email != "you@example.com" || good.Username != "nikmes" || good.DisplayName != "nikmes" {
		t.Fatalf("unexpected normalized request: %+v", good)
	}
	cases := []struct {
		req  Request
		code string
	}{
		{Request{Email: "bad", Username: "nikmes", Password: "1234567890"}, CodeInvalidEmail},
		{Request{Email: "a@b.test", Username: "ab", Password: "1234567890"}, CodeInvalidUsername},
		{Request{Email: "a@b.test", Username: "Bad Name", Password: "1234567890"}, CodeInvalidUsername},
		{Request{Email: "a@b.test", Username: "nikmes", Password: "short"}, CodeWeakPassword},
	}
	for _, c := range cases {
		if _, err := Validate(c.req); CodeOf(err) != c.code {
			t.Fatalf("req %+v: want %s got %v", c.req, c.code, err)
		}
	}
}

type mockKeycloak struct {
	mu               sync.Mutex
	users            map[string]string
	created          map[string]any
	createdID        string
	roleChecked      string
	deleted          string
	roleFail         bool
	conflictStatus   int
	conflictBody     string
	lastCreatePath   string
	lastRoleRequired bool
}

func newMockKeycloak(t *testing.T) (*mockKeycloak, *httptest.Server) {
	t.Helper()
	m := &mockKeycloak{users: map[string]string{}, createdID: "user-123"}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/playos/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" ||
			r.PostForm.Get("client_id") != "playos-accountd" || r.PostForm.Get("client_secret") != "s3cret" {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "admin-token", "expires_in": 300})
	})
	mux.HandleFunc("/admin/realms/playos/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer admin-token" {
			http.Error(w, "no auth", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			field := ""
			if r.URL.Query().Get("email") != "" {
				field = "email"
			} else if r.URL.Query().Get("username") != "" {
				field = "username"
			}
			if field == "" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			val := r.URL.Query().Get(field)
			if id, ok := m.users[field+":"+val]; ok {
				_ = json.NewEncoder(w).Encode([]map[string]string{{"id": id, field: val}})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case http.MethodPost:
			if m.conflictStatus != 0 {
				w.WriteHeader(m.conflictStatus)
				_, _ = w.Write([]byte(m.conflictBody))
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.created = body
			w.Header().Set("Location", "http://keycloak/admin/realms/playos/users/"+m.createdID)
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/admin/realms/playos/roles/player", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "role-player", "name": "player"})
	})
	mux.HandleFunc("/admin/realms/playos/users/", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Method == http.MethodDelete {
			m.deleted = strings.TrimPrefix(r.URL.Path, "/admin/realms/playos/users/")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/role-mappings/realm/composite") && r.Method == http.MethodGet {
			m.roleChecked = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/realms/playos/users/"), "/role-mappings/realm/composite")
			if m.roleFail {
				_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "default-roles-playos"}})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"name": "default-roles-playos"}, {"name": "player"},
			})
			return
		}
		http.NotFound(w, r)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return m, ts
}

func TestCreateAccountSuccess(t *testing.T) {
	m, ts := newMockKeycloak(t)
	svc := NewService(ts.URL, "playos-accountd", "s3cret", "playos")
	res, err := svc.CreateAccount(context.Background(), Request{
		Email: "new@example.com", Username: "newuser", Password: "VeryStrongPass1", DisplayName: "New User",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.AccountID != "user-123" || res.Username != "newuser" || res.Email != "new@example.com" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if m.roleChecked != "user-123" {
		t.Fatalf("player role not verified: %q", m.roleChecked)
	}
	if m.created["username"] != "newuser" || m.created["email"] != "new@example.com" ||
		m.created["firstName"] != "New User" || m.created["lastName"] != "Player" {
		t.Fatalf("unexpected create payload: %+v", m.created)
	}
	creds, _ := m.created["credentials"].([]any)
	if len(creds) != 1 {
		t.Fatalf("missing credentials: %+v", m.created)
	}
}

func TestCreateAccountDuplicates(t *testing.T) {
	m, ts := newMockKeycloak(t)
	svc := NewService(ts.URL, "playos-accountd", "s3cret", "playos")
	m.users["email:dup@example.com"] = "u1"
	_, err := svc.CreateAccount(context.Background(), Request{Email: "dup@example.com", Username: "fresh", Password: "1234567890"})
	if CodeOf(err) != CodeEmailInUse {
		t.Fatalf("want email_in_use got %v", err)
	}
	m.users["username:taken"] = "u2"
	_, err = svc.CreateAccount(context.Background(), Request{Email: "fresh@example.com", Username: "taken", Password: "1234567890"})
	if CodeOf(err) != CodeUsernameInUse {
		t.Fatalf("want username_in_use got %v", err)
	}
	m2, ts2 := newMockKeycloak(t)
	m2.conflictStatus = http.StatusConflict
	m2.conflictBody = `{"errorMessage":"User exists with same email"}`
	svc2 := NewService(ts2.URL, "playos-accountd", "s3cret", "playos")
	_, err = svc2.CreateAccount(context.Background(), Request{Email: "race@example.com", Username: "race", Password: "1234567890"})
	if CodeOf(err) != CodeEmailInUse {
		t.Fatalf("conflict race want email_in_use got %v", err)
	}
}

func TestCreateAccountRoleFailureDeletesUser(t *testing.T) {
	m, ts := newMockKeycloak(t)
	m.roleFail = true
	svc := NewService(ts.URL, "playos-accountd", "s3cret", "playos")
	_, err := svc.CreateAccount(context.Background(), Request{Email: "a@b.test", Username: "abc", Password: "1234567890"})
	if CodeOf(err) != CodeDenied {
		t.Fatalf("want denied got %v", err)
	}
	if m.deleted != "user-123" {
		t.Fatalf("user not cleaned up: %q", m.deleted)
	}
}

func TestUnconfiguredAndTransport(t *testing.T) {
	svc := &Service{}
	if _, err := svc.CreateAccount(context.Background(), Request{}); CodeOf(err) != CodeUnsupported {
		t.Fatalf("unconfigured: %v", err)
	}
	svc = NewService("http://127.0.0.1:1", "id", "sec", "playos")
	_, err := svc.CreateAccount(context.Background(), Request{Email: "a@b.test", Username: "abc", Password: "1234567890"})
	if c := CodeOf(err); c != CodeOffline && c != CodeTimeout {
		t.Fatalf("transport: %v", err)
	}
}
