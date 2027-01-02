// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type claimsKey struct{}

// WriteJSON writes a JSON response with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the standard PlayOS cloud error envelope.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, map[string]string{"error": code, "message": message})
}

// ClaimsFromContext returns the verified ticket claims injected by ServiceAuth.
func ClaimsFromContext(ctx context.Context) (TicketClaims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(TicketClaims)
	return claims, ok
}

func withClaims(ctx context.Context, claims TicketClaims) context.Context {
	return context.WithValue(ctx, claimsKey{}, claims)
}

// ServiceAuth verifies the Bearer ticket for service and injects its claims into the
// request context. When pathTitleParam is non-empty it must be the name of a ServeMux
// path wildcard whose value equals the ticket title (e.g. "title").
func ServiceAuth(next http.Handler, v *Verifier, service, pathTitleParam string) http.Handler {
	if service == "" {
		service = v.ServiceName()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if service != v.ServiceName() {
			WriteError(w, http.StatusInternalServerError, "misconfigured", "service audience mismatch")
			return
		}
		raw := bearerToken(r.Header.Get("Authorization"))
		if raw == "" {
			WriteError(w, http.StatusUnauthorized, "unauthenticated", "missing bearer ticket")
			return
		}
		claims, err := v.verifyTicket(r.Context(), raw, service)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				WriteError(w, http.StatusForbidden, "forbidden", "ticket is not allowed for this request")
				return
			}
			if errors.Is(err, ErrJWKSUnavailable) {
				WriteError(w, http.StatusServiceUnavailable, "unavailable", "ticket verification is unavailable")
				return
			}
			WriteError(w, http.StatusUnauthorized, "unauthenticated", "invalid or expired ticket")
			return
		}
		if pathTitleParam != "" {
			if pathTitle, ok := pathValue(r, pathTitleParam); ok && pathTitle != claims.Title {
				WriteError(w, http.StatusForbidden, "forbidden", "ticket title does not match request path")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(withClaims(r.Context(), claims)))
	})
}

// pathValue reads a ServeMux path wildcard (Go 1.22+).
func pathValue(r *http.Request, name string) (string, bool) {
	v := r.PathValue(name)
	return v, v != ""
}

func bearerToken(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
