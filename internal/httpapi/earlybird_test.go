// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"strings"
	"testing"
)

// Sprint 176: Early Bird accounts (role "earlybird" without admin/publisher)
// are refused by the account service; admin and publisher bypass the gate.
func TestEarlybirdBlockedOnAccountAPI(t *testing.T) {
	f := newFixture(t)
	claims := f.validClaims()
	claims["realm_access"] = map[string]any{"roles": []string{"player", "earlybird"}}
	tok := f.token(t, claims)

	for _, tc := range []struct {
		method, path, body string
	}{
		{"GET", "/api/v1/account", ""},
		{"POST", "/api/v1/tickets", `{"service":"cloud-saves","title":"bunnymark"}`},
		{"GET", "/api/v1/publisher/application", ""},
		{"POST", "/api/v1/publisher/applications", `{"publisher_name":"X","website":"https://example.test","reason":"hello hello"}`},
	} {
		rec := do(f.server, tc.method, tc.path, tok, tc.body)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"error":"earlybird"`) {
			t.Fatalf("earlybird %s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	for _, role := range []string{"admin", "publisher"} {
		c := f.validClaims()
		c["realm_access"] = map[string]any{"roles": []string{"player", "earlybird", role}}
		rec := do(f.server, "GET", "/api/v1/account", f.token(t, c), "")
		if rec.Code != 200 {
			t.Fatalf("%s bypass on /api/v1/account = %d %s", role, rec.Code, rec.Body.String())
		}
		rec = do(f.server, "POST", "/api/v1/tickets", f.token(t, c), `{"service":"cloud-saves","title":"bunnymark"}`)
		if rec.Code != 200 {
			t.Fatalf("%s bypass on /api/v1/tickets = %d %s", role, rec.Code, rec.Body.String())
		}
	}
}
