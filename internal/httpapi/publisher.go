// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/publisher"
)

// SetPublisher enables the Sprint 126 publisher application endpoints.
func (s *Server) SetPublisher(store publisher.Store, granter publisher.RoleGranter) {
	s.publisher = store
	s.roleGranter = granter
}

func (s *Server) publisherAuth(w http.ResponseWriter, r *http.Request) (auth.Claims, bool) {
	claims, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid access token")
		return auth.Claims{}, false
	}
	if earlybirdBlocked(claims) {
		rejectEarlybird(w)
		return auth.Claims{}, false
	}
	if !claims.HasRole("publisher") && !claims.HasRole("admin") {
		// Player tokens can still read their own application; endpoints that
		// require publisher/admin call requireAdmin/requirePublisher.
	}
	return claims, true
}

func (s *Server) requirePublisherStore(w http.ResponseWriter) bool {
	if s.publisher == nil {
		writeError(w, http.StatusServiceUnavailable, "unsupported", "publisher onboarding is not configured")
		return false
	}
	return true
}

func (s *Server) requireAdmin(w http.ResponseWriter, claims auth.Claims) bool {
	if !claims.HasRole("admin") {
		writeError(w, http.StatusForbidden, "forbidden", "admin role required")
		return false
	}
	return true
}

func decodePublisherBody(w http.ResponseWriter, r *http.Request, limit int64, v any, allowEmpty bool) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if errors.Is(err, io.EOF) && allowEmpty {
		return true
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	return true
}

func (s *Server) handlePublisherApplicationGet(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.publisherAuth(w, r)
	if !ok || !s.requirePublisherStore(w) {
		return
	}
	role := "none"
	if claims.HasRole("publisher") || claims.HasRole("admin") {
		role = "publisher"
	}
	resp := map[string]any{
		"ok":          true,
		"username":    claims.PreferredUsername,
		"email":       claims.Email,
		"roles":       nonNilStrings(claims.Roles),
		"role":        role,
		"application": nil,
	}
	app, err := s.publisher.Latest(r.Context(), claims.Tenant, claims.Sub)
	if err == nil {
		resp["application"] = app
	} else if !errors.Is(err, publisher.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "io", "application storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (s *Server) handlePublisherApplicationCreate(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.publisherAuth(w, r)
	if !ok || !s.requirePublisherStore(w) {
		return
	}
	if claims.HasRole("publisher") || claims.HasRole("admin") {
		writeError(w, http.StatusConflict, "already_publisher", "account already has the publisher role")
		return
	}
	var body struct {
		PublisherName string `json:"publisher_name"`
		Website       string `json:"website"`
		Reason        string `json:"reason"`
	}
	if !decodePublisherBody(w, r, 8*1024, &body, false) {
		return
	}
	name, website, reason, err := publisher.ValidateInput(body.PublisherName, body.Website, body.Reason)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	app, err := s.publisher.Create(r.Context(), publisher.Application{
		Tenant:        claims.Tenant,
		KeycloakSub:   claims.Sub,
		Username:      claims.PreferredUsername,
		Email:         claims.Email,
		PublisherName: name,
		Website:       website,
		Reason:        reason,
	}, claims.PreferredUsername, s.now())
	if errors.Is(err, publisher.ErrPending) {
		writeError(w, http.StatusConflict, "application_pending", "a publisher application is already pending")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io", "cannot store application")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "application": app})
}

func (s *Server) handlePublisherApplicationList(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.publisherAuth(w, r)
	if !ok || !s.requireAdmin(w, claims) || !s.requirePublisherStore(w) {
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && !publisher.ValidStatus(status) {
		writeError(w, http.StatusBadRequest, "invalid_request", "status must be pending, approved or rejected")
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeError(w, http.StatusBadRequest, "invalid_request", "limit must be 1..100")
			return
		}
		limit = n
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 1000000 {
			writeError(w, http.StatusBadRequest, "invalid_request", "offset must be a non-negative integer")
			return
		}
		offset = n
	}
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	if len(query) > 100 {
		writeError(w, http.StatusBadRequest, "invalid_request", "query must be at most 100 characters")
		return
	}
	apps, err := s.publisher.List(r.Context(), publisher.ListFilter{
		Tenant: claims.Tenant,
		Status: status,
		Query:  query,
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io", "application storage unavailable")
		return
	}
	out := make([]map[string]any, 0, len(apps))
	for _, a := range apps {
		out = append(out, map[string]any{
			"id": a.ID, "username": a.Username, "email": a.Email,
			"publisher_name": a.PublisherName, "website": a.Website, "reason": a.Reason,
			"status": a.Status, "reject_reason": a.RejectReason,
			"reviewed_by": a.ReviewedBy, "reviewed_at": a.ReviewedAt,
			"created_at": a.CreatedAt, "updated_at": a.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applications": out, "limit": limit, "offset": offset})
}

func (s *Server) publisherID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "not_found", "application not found")
		return 0, false
	}
	return id, true
}

func (s *Server) handlePublisherApplicationApprove(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.publisherAuth(w, r)
	if !ok || !s.requireAdmin(w, claims) || !s.requirePublisherStore(w) {
		return
	}
	id, ok := s.publisherID(w, r)
	if !ok {
		return
	}
	if s.roleGranter == nil {
		writeError(w, http.StatusServiceUnavailable, "unsupported", "publisher role grants are not configured")
		return
	}
	grant := func(ctx context.Context, sub string) error {
		return s.roleGranter.GrantRealmRole(ctx, sub, "publisher")
	}
	app, err := s.publisher.Approve(r.Context(), claims.Tenant, id, claims.Sub, claims.PreferredUsername, s.now(), grant)
	if err != nil {
		switch {
		case errors.Is(err, publisher.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "application not found")
		case errors.Is(err, publisher.ErrInvalidState):
			writeError(w, http.StatusConflict, "invalid_state", "application cannot be approved in its current state")
		case errors.Is(err, publisher.ErrRoleGrant):
			writeError(w, http.StatusBadGateway, "role_grant_failed", "could not grant the publisher role")
		default:
			writeError(w, http.StatusInternalServerError, "io", "cannot approve application")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "application": app})
}

func (s *Server) handlePublisherApplicationReject(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.publisherAuth(w, r)
	if !ok || !s.requireAdmin(w, claims) || !s.requirePublisherStore(w) {
		return
	}
	id, ok := s.publisherID(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if !decodePublisherBody(w, r, 1024, &body, true) {
		return
	}
	reason, err := publisher.ValidateRejectReason(body.Reason)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	app, err := s.publisher.Reject(r.Context(), claims.Tenant, id, reason, claims.Sub, claims.PreferredUsername, s.now())
	if err != nil {
		switch {
		case errors.Is(err, publisher.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "application not found")
		case errors.Is(err, publisher.ErrInvalidState):
			writeError(w, http.StatusConflict, "invalid_state", "application cannot be rejected in its current state")
		default:
			writeError(w, http.StatusInternalServerError, "io", "cannot reject application")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "application": app})
}
