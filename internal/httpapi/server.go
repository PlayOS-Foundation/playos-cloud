// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/accounts"
	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/publisher"
	"github.com/PlayOS-Foundation/playos-cloud/internal/registration"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tickets"
)

type TokenValidator interface {
	Validate(ctx context.Context, token string) (auth.Claims, error)
}

// Registrar creates player-only accounts. registration.Service implements it.
type Registrar interface {
	CreateAccount(ctx context.Context, req registration.Request) (registration.Result, error)
}

type rateWindow struct {
	start time.Time
	count int
}

type registerLimiter struct {
	mu             sync.Mutex
	limit          int
	window         time.Duration
	hits           map[string]rateWindow
	trustForwarded bool
}

func newRegisterLimiter(limit int, trustForwarded bool) *registerLimiter {
	return &registerLimiter{
		limit:          limit,
		window:         time.Hour,
		hits:           make(map[string]rateWindow),
		trustForwarded: trustForwarded,
	}
}

func (l *registerLimiter) clientKey(r *http.Request) string {
	if l.trustForwarded {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (l *registerLimiter) allow(key string, now time.Time) bool {
	if l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	if now.Sub(w.start) >= l.window {
		for k, v := range l.hits {
			if now.Sub(v.start) >= l.window {
				delete(l.hits, k)
			}
		}
		w = rateWindow{start: now}
	}
	if w.count >= l.limit {
		return false
	}
	w.count++
	l.hits[key] = w
	return true
}

type Server struct {
	store       accounts.Store
	validator   TokenValidator
	signer      *tickets.Signer
	issuer      string
	mux         *http.ServeMux
	now         func() time.Time
	registrar   Registrar
	regLimiter  *registerLimiter
	publisher   publisher.Store
	roleGranter publisher.RoleGranter
}

var nameRe = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

func NewServer(store accounts.Store, validator TokenValidator, signer *tickets.Signer, issuer string) *Server {
	s := &Server{
		store:     store,
		validator: validator,
		signer:    signer,
		issuer:    issuer,
		mux:       http.NewServeMux(),
		now:       time.Now,
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/.well-known/jwks.json", s.handleJWKS)
	s.mux.HandleFunc("GET /api/v1/account", s.handleAccount)
	s.mux.HandleFunc("POST /api/v1/tickets", s.handleTickets)
	s.mux.HandleFunc("POST /api/v1/accounts", s.handleCreateAccount)
	s.mux.HandleFunc("GET /api/v1/publisher/application", s.handlePublisherApplicationGet)
	s.mux.HandleFunc("POST /api/v1/publisher/applications", s.handlePublisherApplicationCreate)
	s.mux.HandleFunc("GET /api/v1/publisher/applications", s.handlePublisherApplicationList)
	s.mux.HandleFunc("POST /api/v1/publisher/applications/{id}/approve", s.handlePublisherApplicationApprove)
	s.mux.HandleFunc("POST /api/v1/publisher/applications/{id}/reject", s.handlePublisherApplicationReject)
	return s
}

// SetRegistrar enables POST /api/v1/accounts with a per-client rate limit.
// A nil registrar leaves the endpoint returning 503 unsupported.
func (s *Server) SetRegistrar(reg Registrar, ratePerHour int, trustForwarded bool) {
	s.registrar = reg
	s.regLimiter = newRegisterLimiter(ratePerHour, trustForwarded)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func (s *Server) authenticate(r *http.Request) (auth.Claims, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 8 || h[:7] != "Bearer " {
		return auth.Claims{}, false
	}
	claims, err := s.validator.Validate(r.Context(), h[7:])
	if err != nil {
		return auth.Claims{}, false
	}
	return claims, true
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.signer.JWKS())
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "denied", "missing or invalid access token")
		return
	}
	if earlybirdBlocked(claims) {
		rejectEarlybird(w)
		return
	}
	name := claims.PreferredUsername
	if name == "" {
		name = claims.Email
	}
	acct, err := s.store.Upsert(r.Context(), claims.Tenant, claims.Sub, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io", "account storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account_id":   acct.AccountID,
		"display_name": acct.DisplayName,
		"avatar_url":   nil,
		"tenant":       acct.Tenant,
	})
}

func (s *Server) handleTickets(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "denied", "missing or invalid access token")
		return
	}
	if earlybirdBlocked(claims) {
		rejectEarlybird(w)
		return
	}
	var req struct {
		Service string `json:"service"`
		Title   string `json:"title"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "denied", "invalid request body")
		return
	}
	if !nameRe.MatchString(req.Service) || !nameRe.MatchString(req.Title) {
		writeError(w, http.StatusBadRequest, "denied", "invalid service or title")
		return
	}
	jti, err := randomID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io", "random source unavailable")
		return
	}
	now := s.now()
	claimsMap := tickets.TicketClaims(s.issuer, claims.Sub, req.Service, claims.Tenant, req.Title, jti, now)
	ticket, err := s.signer.Sign(claimsMap)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io", "ticket signing failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     ticket,
		"expires_in": 300,
	})
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	if s.registrar == nil {
		writeError(w, http.StatusServiceUnavailable, registration.CodeUnsupported,
			"account creation is not configured")
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, http.StatusBadRequest, registration.CodeInvalidRequest,
			"expected application/json")
		return
	}
	if s.regLimiter != nil && !s.regLimiter.allow(s.regLimiter.clientKey(r), s.now()) {
		writeError(w, http.StatusTooManyRequests, registration.CodeRateLimited,
			"too many account creation attempts; try again later")
		return
	}
	var req registration.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, registration.CodeInvalidRequest,
			"invalid request body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, registration.CodeInvalidRequest,
			"invalid request body")
		return
	}
	result, err := s.registrar.CreateAccount(r.Context(), req)
	if err != nil {
		code := registration.CodeOf(err)
		status := http.StatusServiceUnavailable
		switch code {
		case registration.CodeInvalidRequest, registration.CodeInvalidEmail,
			registration.CodeInvalidUsername, registration.CodeWeakPassword:
			status = http.StatusBadRequest
		case registration.CodeEmailInUse, registration.CodeUsernameInUse:
			status = http.StatusConflict
		case registration.CodeRateLimited:
			status = http.StatusTooManyRequests
		case registration.CodeDenied:
			status = http.StatusForbidden
		case registration.CodeUnsupported:
			status = http.StatusServiceUnavailable
		case registration.CodeOffline, registration.CodeTimeout:
			status = http.StatusServiceUnavailable
		}
		msg := "account creation failed"
		var re *registration.Error
		if errors.As(err, &re) && re.Message != "" {
			msg = re.Message
		}
		writeError(w, status, code, msg)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":         true,
		"account_id": result.AccountID,
		"username":   result.Username,
		"email":      result.Email,
	})
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
