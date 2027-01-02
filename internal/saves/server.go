// SPDX-License-Identifier: AGPL-3.0-only

package saves

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
)

const serviceName = ServiceName

// Server implements the P3 cloud saves HTTP API.
type Server struct {
	store    Store
	verifier *cloudsvc.Verifier
	limiter  *cloudsvc.RateLimiter
	limits   Limits
	now      func() time.Time
	mux      *http.ServeMux
}

// NewServer wires the saves routes. limiter may be nil to disable rate limiting.
func NewServer(store Store, verifier *cloudsvc.Verifier, limiter *cloudsvc.RateLimiter, limits Limits) *Server {
	if limits.MaxBytes == 0 {
		limits = DefaultLimits()
	}
	s := &Server{
		store:    store,
		verifier: verifier,
		limiter:  limiter,
		limits:   limits,
		now:      time.Now,
		mux:      http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.Handle("GET /api/v1/saves/{title}", s.authed(http.HandlerFunc(s.handleList)))
	s.mux.Handle("GET /api/v1/saves/{title}/{slot}", s.authed(http.HandlerFunc(s.handleDownload)))
	var upload http.Handler = http.HandlerFunc(s.handleUpload)
	var deleteH http.Handler = http.HandlerFunc(s.handleDelete)
	if limiter != nil {
		upload = limiter.Middleware(upload)
		deleteH = limiter.Middleware(deleteH)
	}
	s.mux.Handle("PUT /api/v1/saves/{title}/{slot}", s.authed(upload))
	s.mux.Handle("DELETE /api/v1/saves/{title}/{slot}", s.authed(deleteH))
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

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	metas, total, err := s.store.List(r.Context(), claims.Tenant, claims.Title, claims.Subject)
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "save storage unavailable")
		return
	}
	if metas == nil {
		metas = []Meta{}
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{
		"title":       claims.Title,
		"slots":       metas,
		"count":       len(metas),
		"total_bytes": total,
	})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	slot := r.PathValue("slot")
	if !ValidSlot(slot) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid slot name")
		return
	}
	meta, payload, err := s.store.Get(r.Context(), claims.Tenant, claims.Title, claims.Subject, slot)
	if errors.Is(err, ErrNotFound) {
		cloudsvc.WriteError(w, http.StatusNotFound, "not_found", "save slot not found")
		return
	}
	if err != nil {
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "save storage unavailable")
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, map[string]any{
		"slot":           meta.Slot,
		"version":        meta.Version,
		"sha256":         meta.SHA256,
		"size":           meta.Size,
		"updated_at":     meta.UpdatedAt,
		"payload_base64": base64.StdEncoding.EncodeToString(payload),
	})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	slot := r.PathValue("slot")
	if !ValidSlot(slot) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid slot name")
		return
	}
	maxBody := int64(base64.StdEncoding.EncodedLen(int(s.limits.MaxBytes))) + 4096
	if r.ContentLength > 0 && r.ContentLength > maxBody {
		cloudsvc.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "payload exceeds configured limit")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var req struct {
		BaseVersion   *int   `json:"base_version"`
		SHA256        string `json:"sha256"`
		PayloadBase64 string `json:"payload_base64"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			cloudsvc.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "payload exceeds configured limit")
			return
		}
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if req.BaseVersion == nil || *req.BaseVersion < 0 {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "base_version is required and must be >= 0")
		return
	}
	if !ValidSHA256(req.SHA256) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "sha256 must be 64 lowercase hex characters")
		return
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(req.PayloadBase64)
	if err != nil {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "payload_base64 is not valid canonical base64")
		return
	}
	if int64(len(payload)) > s.limits.MaxBytes {
		cloudsvc.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "payload exceeds configured limit")
		return
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != req.SHA256 {
		cloudsvc.WriteError(w, http.StatusBadRequest, "checksum_mismatch", "sha256 does not match payload")
		return
	}
	meta, err := s.store.Put(r.Context(), claims.Tenant, claims.Title, claims.Subject, slot,
		*req.BaseVersion, req.SHA256, payload, s.limits, s.now())
	if err != nil {
		var ce *ConflictError
		switch {
		case errors.As(err, &ce):
			cloudsvc.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":   "conflict",
				"message": "base version does not match the current slot",
				"current": ce.Current,
			})
		case errors.Is(err, ErrQuota):
			cloudsvc.WriteError(w, http.StatusConflict, "quota_exceeded", "save quota exceeded")
		case errors.Is(err, ErrTooLarge):
			cloudsvc.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "payload exceeds configured limit")
		default:
			cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "save storage unavailable")
		}
		return
	}
	cloudsvc.WriteJSON(w, http.StatusOK, meta)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	claims, _ := cloudsvc.ClaimsFromContext(r.Context())
	slot := r.PathValue("slot")
	if !ValidSlot(slot) {
		cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid slot name")
		return
	}
	baseVersion := 0
	if raw := r.URL.Query().Get("base_version"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			cloudsvc.WriteError(w, http.StatusBadRequest, "invalid_request", "base_version must be >= 0")
			return
		}
		baseVersion = n
	}
	if err := s.store.Delete(r.Context(), claims.Tenant, claims.Title, claims.Subject, slot, baseVersion); err != nil {
		var ce *ConflictError
		if errors.As(err, &ce) {
			cloudsvc.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":   "conflict",
				"message": "base version does not match the current slot",
				"current": ce.Current,
			})
			return
		}
		cloudsvc.WriteError(w, http.StatusInternalServerError, "io", "save storage unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
