// SPDX-License-Identifier: AGPL-3.0-only

package registration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGrantRealmRole(t *testing.T) {
	var (
		lookupPath string
		mappingID  string
		mappingUID string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/playos/protocol/openid-connect/token":
			if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != "playos-accountd" || r.PostForm.Get("client_secret") != "s3cret" {
				http.Error(w, "bad client", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "admin-token", "expires_in": 300})
		case "/admin/realms/playos/roles/publisher":
			if r.Header.Get("Authorization") != "Bearer admin-token" || r.Method != http.MethodGet {
				http.Error(w, "no auth", http.StatusUnauthorized)
				return
			}
			lookupPath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "role-1", "name": "publisher"})
		case "/admin/realms/playos/users/u1/role-mappings/realm":
			if r.Header.Get("Authorization") != "Bearer admin-token" || r.Method != http.MethodPost {
				http.Error(w, "no auth", http.StatusUnauthorized)
				return
			}
			var body []map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			mappingID, _ = body[0]["id"].(string)
			mappingUID = "u1"
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewService(srv.URL, "playos-accountd", "s3cret", "playos")
	if err := svc.GrantRealmRole(context.Background(), "u1", "publisher"); err != nil {
		t.Fatalf("GrantRealmRole: %v", err)
	}
	if lookupPath == "" || mappingUID != "u1" || mappingID != "role-1" {
		t.Fatalf("unexpected calls: lookup=%q user=%q role=%q", lookupPath, mappingUID, mappingID)
	}

	if err := svc.GrantRealmRole(context.Background(), "", "publisher"); CodeOf(err) != CodeInvalidRequest {
		t.Fatalf("empty user: want %s got %v", CodeInvalidRequest, err)
	}
	unconfigured := NewService("", "", "", "")
	if err := unconfigured.GrantRealmRole(context.Background(), "u1", "publisher"); CodeOf(err) != CodeUnsupported {
		t.Fatalf("unconfigured: want %s got %v", CodeUnsupported, err)
	}
}
