package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/accounts"
	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tickets"
)

type TokenValidator interface {
	Validate(ctx context.Context, token string) (auth.Claims, error)
}

type Server struct {
	store     accounts.Store
	validator TokenValidator
	signer    *tickets.Signer
	issuer    string
	mux       *http.ServeMux
	now       func() time.Time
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
	return s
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

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
