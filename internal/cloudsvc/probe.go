// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"database/sql"
	"net/http"
	"time"
)

// NewProbeHandler returns a minimal service handler that exercises the shared
// ticket middleware and health contract. It is used by tests and diagnostics.
func NewProbeHandler(v *Verifier, db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", HealthHandler(db, v.ServiceName()))
	mux.Handle("GET /api/v1/probe/{title}", ServiceAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := ClaimsFromContext(r.Context())
		WriteJSON(w, http.StatusOK, map[string]any{
			"service":   v.ServiceName(),
			"tenant":    claims.Tenant,
			"title":     claims.Title,
			"account":   claims.Subject,
			"ticket_id": claims.ID,
			"expires":   claims.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}), v, v.ServiceName(), "title"))
	return mux
}
