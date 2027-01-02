// SPDX-License-Identifier: AGPL-3.0-only

package achievements

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
)

const serviceName = "achievements"

// Server implements the P5 achievements HTTP API.
type Server struct {
	store    Store
	verifier *cloudsvc.Verifier
	limiter  *cloudsvc.RateLimiter
	now      func() time.Time
	mux      *http.ServeMux
}

// NewServer wires the achievements routes. limiter may be nil to disable rate limiting.
func NewServer(store Store, verifier *cloudsvc.Verifier, limiter *cloudsvc.RateLimiter) *Server {
	s := &Server{store: store, verifier: verifier, limiter: limiter, now: time.Now, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.Handle("GET /api/v1/achievements/{title}", s.authed(http.HandlerFunc(s.handleList)))
	var unlock http.Handler = http.HandlerFunc(s.handleUnlock)
	var progress http.Handler = http.HandlerFunc(s.handleProgress)
	if limiter != nil {
		unlock = limiter.Middleware(unlock)
		progress = limiter.Middleware(progress)
	}
	s.mux.Handle("POST /api/v1/achievements/{title}/{id}/unlock", s.authed(unlock))
	s.mux.Handle("POST /api/v1/achievements/{title}/{id}/progress", s.authed(progress))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func (s *Server) authed(next http.Handler) http.Handler {
	return cloudsvc.ServiceAuth(next, s.verifier, serviceName, "title")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		cloudsvc.WriteError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "service": serviceName})
}

type achievementDTO struct {
	ID          string     `json:"id"`
	Name        *string    `json:"name"`
	Description *string    `json:"description"`
	Icon        *string    `json:"icon"`
	Hidden      bool       `json:"hidden"`
	Points      int        `json:"points"`
	Target      float64    `json:"target"`
	Unlocked    bool       `json:"unlocked"`
	UnlockedAt  *time.Time `json:"unlocked_at"`
	Progress    float64    `json:"progress"`
}

func toDTO(st State) achievementDTO {
	d := st.Definition
	dto := achievementDTO{
		ID: d.ID, Hidden: d.Hidden, Points: d.Points, Target: d.Target,
		Unlocked: st.Unlocked, UnlockedAt: st.UnlockedAt, Progress: st.Progress,
	}
	// Hidden achievements are masked until unlocked (authenticated list only).
	if d.Hidden && !st.Unlocked {
		return dto
	}
	name, desc, icon := d.Name, d.Description, d.Icon
	dto.Name, dto.Description, dto.Icon = &name, &desc, &icon
	return dto
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	states, err := s.store.ListStates(r.Context(), claims.Tenant, claims.Title, claims.Subject)
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "achievement storage unavailable")
		return
	}
	if len(states) == 0 {
		cloudsvc.WriteError(w, http.StatusNotFound, "unknown_title", "no achievements defined for this title")
		return
	}
	list := make([]achievementDTO, 0, len(states))
	for _, st := range states {
		list = append(list, toDTO(st))
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{"achievements": list})
}

func (s *Server) getDefinition(w http.ResponseWriter, r *http.Request, claims cloudsvc.TicketClaims, id string) (Definition, bool) {
	def, err := s.store.GetDefinition(r.Context(), claims.Tenant, claims.Title, id)
	if err == nil {
		return def, true
	}
	if !errors.Is(err, ErrDefinitionNotFound) {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "achievement storage unavailable")
		return Definition{}, false
	}
	states, listErr := s.store.ListStates(r.Context(), claims.Tenant, claims.Title, claims.Subject)
	if listErr != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "achievement storage unavailable")
		return Definition{}, false
	}
	if len(states) == 0 {
		cloudsvc.WriteError(w, http.StatusNotFound, "unknown_title", "no achievements defined for this title")
		return Definition{}, false
	}
	cloudsvc.WriteError(w, http.StatusNotFound, "unknown_achievement", "achievement not found")
	return Definition{}, false
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	def, ok := s.getDefinition(w, r, claims, id)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if trimmed := trimSpace(body); len(trimmed) > 0 {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil || len(obj) != 0 {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "unlock body must be empty or {}")
			return
		}
	}
	result, err := s.store.Unlock(r.Context(), def, claims.Subject, s.now())
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "achievement storage unavailable")
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, result)
}

func trimSpace(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\n' || b[start] == '\r' || b[start] == '\t') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\n' || b[end-1] == '\r' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}

func (s *Server) handleProgress(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	def, ok := s.getDefinition(w, r, claims, id)
	if !ok {
		return
	}
	var req struct {
		Value *float64 `json:"value"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Value == nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if err := ValidateProgress(def, *req.Value); err != nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "progress is invalid for this achievement")
		return
	}
	result, err := s.store.Progress(r.Context(), def, claims.Subject, *req.Value, s.now())
	if err != nil {
		if errors.Is(err, ErrInvalidProgress) {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "progress is invalid for this achievement")
			return
		}
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "achievement storage unavailable")
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, result)
}
