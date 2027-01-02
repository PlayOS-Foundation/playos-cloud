// SPDX-License-Identifier: AGPL-3.0-only

package leaderboards

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
)

const serviceName = "leaderboards"

// Server implements the P4 leaderboards HTTP API.
type Server struct {
	store    Store
	verifier *cloudsvc.Verifier
	limiter  *cloudsvc.RateLimiter
	now      func() time.Time
	mux      *http.ServeMux
}

// NewServer wires the leaderboards routes. limiter may be nil to disable rate limiting.
func NewServer(store Store, verifier *cloudsvc.Verifier, limiter *cloudsvc.RateLimiter) *Server {
	s := &Server{store: store, verifier: verifier, limiter: limiter, now: time.Now, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.Handle("GET /api/v1/leaderboards/{title}", s.authed(http.HandlerFunc(s.handleList)))
	s.mux.Handle("GET /api/v1/leaderboards/{title}/{board}", s.authed(http.HandlerFunc(s.handleGet)))
	submit := s.authed(http.HandlerFunc(s.handleSubmit))
	if limiter != nil {
		submit = s.authed(limiter.Middleware(http.HandlerFunc(s.handleSubmit)))
	}
	s.mux.Handle("POST /api/v1/leaderboards/{title}/{board}/scores", submit)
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

type boardDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ScoreType   string `json:"score_type"`
	Order       string `json:"order"`
	Unit        string `json:"unit"`
	Visibility  string `json:"visibility"`
}

func toBoardDTO(d Definition) boardDTO {
	return boardDTO{ID: d.BoardID, Name: d.Name, Description: d.Description,
		ScoreType: d.ScoreType, Order: d.Order, Unit: d.Unit, Visibility: d.Visibility}
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	defs, err := s.store.ListDefinitions(r.Context(), claims.Tenant, claims.Title)
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "leaderboard storage unavailable")
		return
	}
	if len(defs) == 0 {
		cloudsvc.WriteError(w, http.StatusNotFound, "unknown_title", "no leaderboards defined for this title")
		return
	}
	boards := make([]boardDTO, 0, len(defs))
	for _, d := range defs {
		boards = append(boards, toBoardDTO(d))
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{"boards": boards})
}

func (s *Server) getDefinition(w http.ResponseWriter, r *http.Request, claims cloudsvc.TicketClaims, boardID string) (Definition, bool) {
	def, err := s.store.GetDefinition(r.Context(), claims.Tenant, claims.Title, boardID)
	if err == nil {
		return def, true
	}
	if !errors.Is(err, ErrDefinitionNotFound) {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "leaderboard storage unavailable")
		return Definition{}, false
	}
	defs, listErr := s.store.ListDefinitions(r.Context(), claims.Tenant, claims.Title)
	if listErr != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "leaderboard storage unavailable")
		return Definition{}, false
	}
	if len(defs) == 0 {
		cloudsvc.WriteError(w, http.StatusNotFound, "unknown_title", "no leaderboards defined for this title")
		return Definition{}, false
	}
	cloudsvc.WriteError(w, http.StatusNotFound, "unknown_board", "leaderboard board not found")
	return Definition{}, false
}

type meDTO struct {
	Rank       int       `json:"rank"`
	Score      float64   `json:"score"`
	AchievedAt time.Time `json:"achieved_at"`
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	boardID := r.PathValue("board")
	def, ok := s.getDefinition(w, r, claims, boardID)
	if !ok {
		return
	}
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "limit must be 1..100")
			return
		}
		limit = n
	}
	around := false
	if raw := r.URL.Query().Get("around"); raw != "" {
		switch raw {
		case "1", "true":
			around = true
		case "0", "false":
			around = false
		default:
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "around must be 0 or 1")
			return
		}
	}
	view, err := s.store.Leaderboard(r.Context(), def, claims.Subject, limit, around)
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "leaderboard storage unavailable")
		return
	}
	if view.Entries == nil {
		view.Entries = []Entry{}
	}
	var me *meDTO
	if view.Me != nil {
		me = &meDTO{Rank: view.Me.Rank, Score: view.Me.Score, AchievedAt: view.Me.AchievedAt}
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{
		"board":   toBoardDTO(def),
		"entries": view.Entries,
		"me":      me,
		"total":   view.Total,
	})
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	boardID := r.PathValue("board")
	def, ok := s.getDefinition(w, r, claims, boardID)
	if !ok {
		return
	}
	var req struct {
		Score    *float64        `json:"score"`
		Metadata json.RawMessage `json:"metadata"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Score == nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if err := ValidateScore(def, *req.Score); err != nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "score is invalid for this board")
		return
	}
	metadata := []byte("{}")
	if len(req.Metadata) > 0 {
		trimmed := bytes.TrimSpace(req.Metadata)
		if len(trimmed) > MaxMetadataBytes {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "metadata is too large")
			return
		}
		if len(trimmed) > 0 {
			if trimmed[0] != '{' || !json.Valid(trimmed) {
				cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "metadata must be a JSON object")
				return
			}
			metadata = trimmed
		}
	}
	result, err := s.store.SubmitScore(r.Context(), def, claims.Subject, *req.Score, metadata, s.now())
	if err != nil {
		if errors.Is(err, ErrInvalidScore) {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "score is invalid for this board")
			return
		}
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "leaderboard storage unavailable")
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, result)
}
