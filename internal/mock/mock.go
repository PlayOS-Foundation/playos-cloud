// SPDX-License-Identifier: AGPL-3.0-only

package mock

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	BaseURL    string
	Realm      string
	Tenant     string
	Username   string
	Password   string
	Sub        string
	Email      string
	Interval   int
	ExpiresIn  int
	TicketSeed []byte
}

type user struct {
	Sub      string
	Username string
	Email    string
	Tenant   string
}

type deviceCode struct {
	UserCode  string
	State     string // pending, approved, denied, expired
	User      user
	ExpiresAt time.Time
	Interval  int
	LastPoll  time.Time
}

type server struct {
	cfg        Config
	rsaKey     *rsa.PrivateKey
	rsaKid     string
	ticketPriv ed25519.PrivateKey
	ticketKid  string

	mu           sync.Mutex
	devices      map[string]*deviceCode
	byUserCode   map[string]string
	accessTokens map[string]user
	refreshToken map[string]user
	revoked      []string
	ticketsMint  int
	devicePolls  int
}

func New(cfg Config) (*http.ServeMux, *server, error) {
	if cfg.Realm == "" {
		cfg.Realm = "playos"
	}
	if cfg.Tenant == "" {
		cfg.Tenant = cfg.Realm
	}
	if cfg.Username == "" {
		cfg.Username = "player1"
	}
	if cfg.Password == "" {
		cfg.Password = "PlayerPass123!"
	}
	if cfg.Sub == "" {
		cfg.Sub = "acct-1"
	}
	if cfg.Email == "" {
		cfg.Email = "player1@example.com"
	}
	if cfg.Interval == 0 {
		cfg.Interval = 5
	}
	if cfg.ExpiresIn == 0 {
		cfg.ExpiresIn = 600
	}
	if len(cfg.TicketSeed) != ed25519.SeedSize {
		cfg.TicketSeed = make([]byte, 32)
		for i := range cfg.TicketSeed {
			cfg.TicketSeed[i] = byte(i + 1)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	s := &server{
		cfg:          cfg,
		rsaKey:       key,
		rsaKid:       "mock-rsa-1",
		ticketPriv:   ed25519.NewKeyFromSeed(cfg.TicketSeed),
		ticketKid:    "mock-ed-1",
		devices:      make(map[string]*deviceCode),
		byUserCode:   make(map[string]string),
		accessTokens: make(map[string]user),
		refreshToken: make(map[string]user),
	}
	mux := http.NewServeMux()
	prefix := "/realms/" + cfg.Realm
	mux.HandleFunc(prefix+"/.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc(prefix+"/protocol/openid-connect/auth/device", s.handleDeviceAuth)
	mux.HandleFunc(prefix+"/protocol/openid-connect/token", s.handleToken)
	mux.HandleFunc(prefix+"/protocol/openid-connect/revoke", s.handleRevoke)
	mux.HandleFunc(prefix+"/protocol/openid-connect/certs", s.handleJWKS)
	mux.HandleFunc("/api/v1/account", s.handleAccount)
	mux.HandleFunc("/api/v1/tickets", s.handleTickets)
	mux.HandleFunc("/api/v1/.well-known/jwks.json", s.handleTicketJWKS)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("/_mock/device/approve", s.handleApprove)
	mux.HandleFunc("/_mock/device/deny", s.handleDeny)
	mux.HandleFunc("/_mock/device/expire", s.handleExpire)
	mux.HandleFunc("/_mock/state", s.handleState)
	return mux, s, nil
}

func (s *server) issuer() string {
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/realms/" + s.cfg.Realm
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s *server) signRS256(claims map[string]any) string {
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": s.rsaKid}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return input + "." + b64(sig)
}

func (s *server) signTicket(claims map[string]any) string {
	header := map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": s.ticketKid}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := b64(hb) + "." + b64(cb)
	sig := ed25519.Sign(s.ticketPriv, []byte(input))
	return input + "." + b64(sig)
}

func defaultUser(cfg Config) user {
	return user{Sub: cfg.Sub, Username: cfg.Username, Email: cfg.Email, Tenant: cfg.Tenant}
}

func (s *server) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	iss := s.issuer()
	writeJSON(w, 200, map[string]any{
		"issuer":                           iss,
		"authorization_endpoint":           iss + "/protocol/openid-connect/auth",
		"token_endpoint":                   iss + "/protocol/openid-connect/token",
		"device_authorization_endpoint":    iss + "/protocol/openid-connect/auth/device",
		"revocation_endpoint":              iss + "/protocol/openid-connect/revoke",
		"jwks_uri":                         iss + "/protocol/openid-connect/certs",
		"code_challenge_methods_supported": []string{"S256"},
		"grant_types_supported": []string{
			"authorization_code", "password", "refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
		},
	})
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64(b)
}

func (s *server) handleDeviceAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "invalid_request"})
		return
	}
	_ = r.ParseForm()
	if r.Form.Get("client_id") != "playos-device" {
		writeJSON(w, 400, map[string]string{"error": "invalid_client"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	code := randomToken(24)
	userCode := strings.ToUpper(randomToken(6))[:4] + "-" + strings.ToUpper(randomToken(6))[:4]
	s.devices[code] = &deviceCode{
		UserCode:  userCode,
		State:     "pending",
		ExpiresAt: time.Now().Add(time.Duration(s.cfg.ExpiresIn) * time.Second),
		Interval:  s.cfg.Interval,
	}
	s.byUserCode[userCode] = code
	ver := s.cfg.BaseURL + "/realms/" + s.cfg.Realm + "/device"
	writeJSON(w, 200, map[string]any{
		"device_code":               code,
		"user_code":                 userCode,
		"verification_uri":          ver,
		"verification_uri_complete": ver + "?user_code=" + userCode,
		"expires_in":                s.cfg.ExpiresIn,
		"interval":                  s.cfg.Interval,
	})
}

func (s *server) issue(w http.ResponseWriter, u user) {
	now := time.Now().Unix()
	access := s.signRS256(map[string]any{
		"iss": s.issuer(), "sub": u.Sub, "email": u.Email, "email_verified": true,
		"preferred_username": u.Username, "roles": []string{"player"}, "tenant": u.Tenant,
		"azp": "playos-device", "aud": "account", "iat": now, "exp": now + 300, "jti": randomToken(12),
	})
	id := s.signRS256(map[string]any{
		"iss": s.issuer(), "sub": u.Sub, "email": u.Email, "email_verified": true,
		"preferred_username": u.Username, "roles": []string{"player"}, "tenant": u.Tenant,
		"aud": "playos-device", "iat": now, "exp": now + 300,
	})
	refresh := "rt-" + randomToken(24)
	s.accessTokens[access] = u
	s.refreshToken[refresh] = u
	writeJSON(w, 200, map[string]any{
		"access_token": access, "id_token": id, "refresh_token": refresh,
		"expires_in": 300, "refresh_expires_in": 1800,
		"token_type": "Bearer", "scope": "openid profile email",
	})
}

func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "invalid_request"})
		return
	}
	_ = r.ParseForm()
	grant := r.Form.Get("grant_type")
	if r.Form.Get("client_id") != "playos-device" {
		writeJSON(w, 400, map[string]string{"error": "invalid_client"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch grant {
	case "urn:ietf:params:oauth:grant-type:device_code":
		s.devicePolls++
		dc := s.devices[r.Form.Get("device_code")]
		if dc == nil {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		if time.Now().After(dc.ExpiresAt) {
			dc.State = "expired"
		}
		switch dc.State {
		case "pending":
			writeJSON(w, 400, map[string]string{"error": "authorization_pending"})
		case "denied":
			writeJSON(w, 400, map[string]string{"error": "access_denied"})
		case "expired":
			writeJSON(w, 400, map[string]string{"error": "expired_token"})
		case "approved":
			delete(s.devices, r.Form.Get("device_code"))
			delete(s.byUserCode, dc.UserCode)
			s.issue(w, dc.User)
		default:
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		}
	case "password":
		u := defaultUser(s.cfg)
		if r.Form.Get("username") != s.cfg.Username || r.Form.Get("password") != s.cfg.Password {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Invalid user credentials"})
			return
		}
		s.issue(w, u)
	case "refresh_token":
		old := r.Form.Get("refresh_token")
		u, ok := s.refreshToken[old]
		if !ok {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		delete(s.refreshToken, old)
		s.issue(w, u)
	default:
		writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (s *server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tok := r.Form.Get("token")
	s.mu.Lock()
	_, ok := s.refreshToken[tok]
	if ok {
		delete(s.refreshToken, tok)
	}
	s.revoked = append(s.revoked, tok)
	s.mu.Unlock()
	w.WriteHeader(200)
}

func (s *server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	e := big.NewInt(int64(s.rsaKey.E)).Bytes()
	writeJSON(w, 200, map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": s.rsaKid, "alg": "RS256", "use": "sig",
		"n": b64(s.rsaKey.N.Bytes()), "e": b64(e),
	}}})
}

func (s *server) bearerUser(r *http.Request) (user, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return user{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.accessTokens[strings.TrimPrefix(h, "Bearer ")]
	return u, ok
}

func (s *server) handleAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := s.bearerUser(r)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "denied", "message": "invalid token"})
		return
	}
	writeJSON(w, 200, map[string]any{
		"account_id": u.Sub, "display_name": u.Username, "avatar_url": nil, "tenant": u.Tenant,
	})
}

func (s *server) handleTickets(w http.ResponseWriter, r *http.Request) {
	u, ok := s.bearerUser(r)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "denied", "message": "invalid token"})
		return
	}
	var req struct {
		Service string `json:"service"`
		Title   string `json:"title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Service == "" || req.Title == "" {
		writeJSON(w, 400, map[string]string{"error": "denied", "message": "invalid request"})
		return
	}
	now := time.Now().Unix()
	tok := s.signTicket(map[string]any{
		"iss": strings.TrimRight(s.cfg.BaseURL, "/"), "sub": u.Sub, "aud": req.Service,
		"tenant": u.Tenant, "title": req.Title, "iat": now, "exp": now + 300, "jti": randomToken(12),
	})
	s.mu.Lock()
	s.ticketsMint++
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ticket": tok, "expires_in": 300})
}

func (s *server) handleTicketJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := s.ticketPriv.Public().(ed25519.PublicKey)
	writeJSON(w, 200, map[string]any{"keys": []map[string]any{{
		"kty": "OKP", "crv": "Ed25519", "x": b64(pub), "kid": s.ticketKid, "alg": "EdDSA", "use": "sig",
	}}})
}

func (s *server) controlFields(r *http.Request) map[string]string {
	out := make(map[string]string)
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var m map[string]string
		if json.NewDecoder(r.Body).Decode(&m) == nil {
			return m
		}
	}
	_ = r.ParseForm()
	for k := range r.Form {
		out[k] = r.Form.Get(k)
	}
	for _, kv := range strings.Split(r.URL.RawQuery, "&") {
		if kv == "" {
			continue
		}
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			out[parts[0]] = parts[1]
		}
	}
	return out
}

func (s *server) handleApprove(w http.ResponseWriter, r *http.Request) {
	f := s.controlFields(r)
	code, ok := s.byUserCode[f["user_code"]]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown_user_code"})
		return
	}
	u := defaultUser(s.cfg)
	if f["sub"] != "" {
		u.Sub = f["sub"]
	}
	if f["username"] != "" {
		u.Username = f["username"]
	}
	if f["email"] != "" {
		u.Email = f["email"]
	}
	if f["tenant"] != "" {
		u.Tenant = f["tenant"]
	}
	s.mu.Lock()
	s.devices[code].State = "approved"
	s.devices[code].User = u
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true, "sub": u.Sub, "username": u.Username})
}

func (s *server) handleDeny(w http.ResponseWriter, r *http.Request) {
	f := s.controlFields(r)
	code, ok := s.byUserCode[f["user_code"]]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown_user_code"})
		return
	}
	s.mu.Lock()
	s.devices[code].State = "denied"
	s.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *server) handleExpire(w http.ResponseWriter, r *http.Request) {
	f := s.controlFields(r)
	code, ok := s.byUserCode[f["user_code"]]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown_user_code"})
		return
	}
	s.mu.Lock()
	s.devices[code].ExpiresAt = time.Now().Add(-time.Second)
	s.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *server) handleState(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	refreshes := make([]string, 0, len(s.refreshToken))
	for k := range s.refreshToken {
		refreshes = append(refreshes, k)
	}
	writeJSON(w, 200, map[string]any{
		"issuer":         s.issuer(),
		"ticket_issuer":  strings.TrimRight(s.cfg.BaseURL, "/"),
		"revoked":        s.revoked,
		"active_refresh": refreshes,
		"tickets_minted": s.ticketsMint,
		"device_polls":   s.devicePolls,
		"tenant":         s.cfg.Tenant,
		"sub":            s.cfg.Sub,
		"username":       s.cfg.Username,
		"interval":       strconv.Itoa(s.cfg.Interval),
	})
}

// Base64 helper exported for tests needing the mock's ticket public key format.
func B64(b []byte) string { return b64(b) }

var _ = fmt.Sprintf
