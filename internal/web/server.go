// SPDX-License-Identifier: AGPL-3.0-only

// Package web implements the PlayOSUniverse website BFF: OIDC authorization
// code + PKCE for the public playos-web client, in-memory sessions and the
// device-link /activate route. It serves the static site from SiteDir.
package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Ensure WOFF2 web fonts are served with the correct MIME type even when the
// host has no mime.types entry (minimal containers); S143.
func init() {
	if mime.TypeByExtension(".woff2") == "" {
		_ = mime.AddExtensionType(".woff2", "font/woff2")
	}
}

const (
	stateCookieName   = "playos_oidc"
	sessionCookieName = "playos_session"
	stateTTL          = 10 * time.Minute
)

// Config configures the BFF. Issuer/ClientID/RedirectURL are public values
// (used in browser redirects and token validation); TokenURL and JWKSURL may
// point at an internal address (e.g. http://keycloak:8080) in Compose.
type Config struct {
	Issuer          string
	ClientID        string
	RedirectURL     string
	AuthURL         string
	TokenURL        string
	JWKSURL         string
	LogoutURL       string
	DeviceVerifyURL string
	SiteDir         string
	SessionKey      []byte
	SessionTTL      time.Duration
	SecureCookies   bool
	// AccountdURL is the internal account service base URL used by the
	// publisher application proxy (e.g. http://accountd:8080).
	AccountdURL string
	// MarketplaceURL is the internal marketplace base URL used by the
	// publisher console proxy (e.g. http://marketplaced:8080).
	MarketplaceURL string
	// MaxUploadBytes caps streamed publisher uploads (default 1 GiB).
	MaxUploadBytes int64
	// AllowedNextOrigins lists absolute origins (scheme://host) that /auth/login
	// and /auth/register may return to via ?next=; relative paths always work.
	AllowedNextOrigins []string
	// CORSOrigins lists origins allowed to read /auth/session and /auth/logout
	// cross-origin with credentials (e.g. https://store.playos.dev).
	CORSOrigins []string
	// CookieDomain, when set (e.g. ".playos.dev"), scopes the session cookie to
	// sibling hosts so store.playos.dev can present it to the marketplace
	// pre-launch gate (Sprint 176). Empty keeps the cookie host-only.
	CookieDomain string
	Now          func() time.Time
	HTTPClient   *http.Client
}

type session struct {
	ID           string
	Sub          string
	Email        string
	Username     string
	IDToken      string
	AccessToken  string
	RefreshToken string
	AccessExp    time.Time
	Roles        []string
	ExpiresAt    time.Time
}

type statePayload struct {
	State    string `json:"s"`
	Verifier string `json:"v"`
	Nonce    string `json:"n"`
	Next     string `json:"x"`
	Created  int64  `json:"c"`
}

type Server struct {
	cfg   Config
	mux   *http.ServeMux
	files http.Handler

	mu       sync.Mutex
	sessions map[string]*session

	jwksMu    sync.Mutex
	jwksCache map[string]rsaKey
}

// New builds the BFF handler. Missing optional URLs are derived from Issuer.
func New(cfg Config) (*Server, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("web: Issuer, ClientID and RedirectURL are required")
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.AuthURL == "" {
		cfg.AuthURL = cfg.Issuer + "/protocol/openid-connect/auth"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = cfg.Issuer + "/protocol/openid-connect/token"
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = cfg.Issuer + "/protocol/openid-connect/certs"
	}
	if cfg.LogoutURL == "" {
		cfg.LogoutURL = cfg.Issuer + "/protocol/openid-connect/logout"
	}
	if cfg.DeviceVerifyURL == "" {
		cfg.DeviceVerifyURL = cfg.Issuer + "/device"
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = 1 << 30
	}
	cfg.MarketplaceURL = strings.TrimRight(strings.TrimSpace(cfg.MarketplaceURL), "/")
	cfg.AccountdURL = strings.TrimRight(strings.TrimSpace(cfg.AccountdURL), "/")
	if len(cfg.SessionKey) == 0 {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		cfg.SessionKey = key
	}
	allowedNext, err := normalizeOrigins(cfg.AllowedNextOrigins)
	if err != nil {
		return nil, err
	}
	corsOrigins, err := normalizeOrigins(cfg.CORSOrigins)
	if err != nil {
		return nil, err
	}
	cfg.AllowedNextOrigins = allowedNext
	cfg.CORSOrigins = corsOrigins
	cfg.CookieDomain = strings.ToLower(strings.TrimSpace(cfg.CookieDomain))
	if cfg.CookieDomain != "" && !cookieDomainRE.MatchString(cfg.CookieDomain) {
		return nil, fmt.Errorf("web: invalid CookieDomain %q", cfg.CookieDomain)
	}
	s := &Server{
		cfg:       cfg,
		mux:       http.NewServeMux(),
		sessions:  make(map[string]*session),
		jwksCache: make(map[string]rsaKey),
	}
	if cfg.SiteDir != "" {
		abs, err := filepath.Abs(cfg.SiteDir)
		if err == nil {
			if st, err := os.Stat(abs); err == nil && st.IsDir() {
				s.files = http.FileServer(http.Dir(abs))
			}
		}
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/auth/login", s.handleLogin)
	s.mux.HandleFunc("/auth/register", s.handleRegister)
	s.mux.HandleFunc("/auth/callback", s.handleCallback)
	s.mux.HandleFunc("/auth/logout", s.handleLogout)
	s.mux.HandleFunc("/auth/session", s.handleSession)
	s.mux.HandleFunc("/welcome", s.handleWelcome)
	s.mux.HandleFunc("/activate", s.handleActivate)
	s.mux.HandleFunc("/publisher", s.handlePublisherPage)
	s.mux.HandleFunc("/publisher/", s.handlePublisherPage)
	s.mux.HandleFunc("/publisher/api/", s.handlePublisherAPIFallback)
	s.mux.HandleFunc("GET /publisher/api/me", s.handlePublisherMe)
	s.mux.HandleFunc("POST /publisher/api/apply", s.handlePublisherApply)
	s.mux.HandleFunc("GET /publisher/api/admin/applications", s.handlePublisherAdminList)
	s.mux.HandleFunc("POST /publisher/api/admin/applications/{id}/approve", s.handlePublisherAdminApprove)
	s.mux.HandleFunc("POST /publisher/api/admin/applications/{id}/reject", s.handlePublisherAdminReject)

	// Sprint 147: publisher console marketplace proxy (server-side session token).
	s.mux.HandleFunc("GET /publisher/api/marketplace/packages", s.handlePublisherMarketplacePackagesList)
	s.mux.HandleFunc("POST /publisher/api/marketplace/packages", s.handlePublisherMarketplaceUpload)
	s.mux.HandleFunc("GET /publisher/api/marketplace/packages/{app}/{ver}", s.handlePublisherMarketplacePackageDetail)
	s.mux.HandleFunc("POST /publisher/api/marketplace/packages/{app}/{ver}/publish", s.handlePublisherMarketplacePublish)
	s.mux.HandleFunc("POST /publisher/api/marketplace/packages/{app}/{ver}/unpublish", s.handlePublisherMarketplaceUnpublish)
	s.mux.HandleFunc("GET /publisher/api/marketplace/packages/{app}/{ver}/channels", s.handlePublisherMarketplaceChannels)
	s.mux.HandleFunc("POST /publisher/api/marketplace/packages/{app}/{ver}/channels/{ch}/publish", s.handlePublisherMarketplaceChannelPublish)
	s.mux.HandleFunc("POST /publisher/api/marketplace/packages/{app}/{ver}/channels/{ch}/unpublish", s.handlePublisherMarketplaceChannelUnpublish)
	s.mux.HandleFunc("PUT /publisher/api/marketplace/packages/{app}/{ver}/metadata", s.handlePublisherMarketplaceMetadata)
	s.mux.HandleFunc("GET /publisher/api/marketplace/apps/{app}", s.handlePublisherMarketplaceAppView)
	s.mux.HandleFunc("PUT /publisher/api/marketplace/apps/{app}/meta", s.handlePublisherMarketplaceAppMeta)
	// Sprint 177: publisher screenshot media uploads (store-hosted screenshots).
	s.mux.HandleFunc("PUT /publisher/api/marketplace/apps/{app}/media/{name}", s.handlePublisherMarketplaceMediaUpload)
	s.mux.HandleFunc("DELETE /publisher/api/marketplace/apps/{app}/media/{name}", s.handlePublisherMarketplaceMediaDelete)
	s.mux.HandleFunc("GET /publisher/api/marketplace/admin/audit", s.handlePublisherMarketplaceAudit)
	s.mux.HandleFunc("GET /publisher/api/marketplace/admin/featured", s.handlePublisherMarketplaceAdminFeaturedGet)
	s.mux.HandleFunc("PUT /publisher/api/marketplace/admin/featured", s.handlePublisherMarketplaceAdminFeaturedPut)
	s.mux.HandleFunc("/", s.handleStatic)
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/auth/session" || r.URL.Path == "/auth/logout" {
		s.applyCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if s.gateEarlybird(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func normalizeOrigins(raw []string) ([]string, error) {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		value := strings.TrimSpace(entry)
		if value == "" {
			continue
		}
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("web: invalid allowed origin %q", entry)
		}
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		if !seen[origin] {
			seen[origin] = true
			out = append(out, origin)
		}
	}
	return out, nil
}

// applyCORS sets exact-origin credentialed CORS headers for allowlisted origins
// on the endpoints the store portal reads cross-origin. Vary: Origin is always
// set so caches do not serve one origin's response to another.
func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Origin")
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return
	}
	for _, allowed := range s.cfg.CORSOrigins {
		if strings.ToLower(origin) != allowed {
			continue
		}
		w.Header().Set("Access-Control-Allow-Origin", allowed)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Accept")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		return
	}
}

// allowedNext returns the redirect target for an auth flow: relative paths are
// allowed as before, and absolute URLs are allowed only when their origin is
// in AllowedNextOrigins.
func (s *Server) allowedNext(raw string) string {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\\") {
		return "/"
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return "/"
		}
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return "/"
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, allowed := range s.cfg.AllowedNextOrigins {
		if origin == allowed {
			return raw
		}
	}
	return "/"
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.files == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/" {
		http.ServeFile(w, r, filepath.Join(s.siteDir(), "index.html"))
		return
	}
	s.files.ServeHTTP(w, r)
}

func (s *Server) siteDir() string {
	abs, _ := filepath.Abs(s.cfg.SiteDir)
	return abs
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	s.beginAuth(w, r, false)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	s.beginAuth(w, r, true)
}

func (s *Server) beginAuth(w http.ResponseWriter, r *http.Request, register bool) {
	next := s.allowedNext(r.URL.Query().Get("next"))
	state := randToken(24)
	verifier := randToken(32)
	nonce := randToken(24)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	payload, err := json.Marshal(statePayload{
		State:    state,
		Verifier: verifier,
		Nonce:    nonce,
		Next:     next,
		Created:  s.cfg.Now().Unix(),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.setStateCookie(w, s.signState(payload))

	q := url.Values{}
	q.Set("client_id", s.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile email")
	q.Set("redirect_uri", s.cfg.RedirectURL)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if register {
		q.Set("prompt", "create")
	}
	if hint := strings.TrimSpace(r.URL.Query().Get("login_hint")); hint != "" {
		q.Set("login_hint", hint)
	}
	loc := s.cfg.AuthURL
	if strings.Contains(loc, "?") {
		loc += "&" + q.Encode()
	} else {
		loc += "?" + q.Encode()
	}
	http.Redirect(w, r, loc, http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	if e := r.URL.Query().Get("error"); e != "" {
		desc := r.URL.Query().Get("error_description")
		s.renderError(w, r, "Sign-in failed: "+e+" "+desc)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		s.renderError(w, r, "Sign-in failed: missing code or state.")
		return
	}
	payload, err := s.readStateCookie(r)
	if err != nil {
		s.renderError(w, r, "Sign-in failed: the sign-in attempt expired. Please try again.")
		return
	}
	s.clearStateCookie(w)
	if payload.State != state {
		s.renderError(w, r, "Sign-in failed: state mismatch.")
		return
	}
	if s.cfg.Now().Unix()-payload.Created > int64(stateTTL.Seconds()) {
		s.renderError(w, r, "Sign-in failed: the sign-in attempt expired. Please try again.")
		return
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.RedirectURL)
	form.Set("client_id", s.cfg.ClientID)
	form.Set("code_verifier", payload.Verifier)
	tok, err := s.exchangeToken(r, form)
	if err != nil {
		s.renderError(w, r, "Sign-in failed: "+err.Error())
		return
	}
	claims, err := s.verifyIDToken(tok.IDToken, payload.Nonce)
	if err != nil {
		s.renderError(w, r, "Sign-in failed: "+err.Error())
		return
	}
	sid := randToken(32)
	now := s.cfg.Now()
	accessExp := now.Add(5 * time.Minute)
	if tok.ExpiresIn > 0 {
		accessExp = now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	sess := &session{
		ID:           sid,
		Sub:          claims.Sub,
		Email:        claims.Email,
		Username:     claims.PreferredUsername,
		IDToken:      tok.IDToken,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		AccessExp:    accessExp,
		Roles:        rolesFromClaims(claims),
		ExpiresAt:    now.Add(s.cfg.SessionTTL),
	}
	s.mu.Lock()
	for id, existing := range s.sessions {
		if now.After(existing.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
	s.sessions[sid] = sess
	s.mu.Unlock()
	s.setSessionCookie(w, sid)
	target := s.allowedNext(payload.Next)
	if s.isEarlybird(sess) && !strings.HasPrefix(target, "/activate") {
		target = "/welcome"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess != nil {
		s.mu.Lock()
		delete(s.sessions, sess.ID)
		s.mu.Unlock()
	}
	s.clearSessionCookie(w)
	target := s.allowedNext(r.URL.Query().Get("next"))
	if target != "/" {
		if strings.HasPrefix(target, "/") {
			target = s.origin() + target
		}
	} else {
		target = s.origin() + "/"
	}
	if sess != nil && sess.IDToken != "" {
		u, err := url.Parse(s.cfg.LogoutURL)
		if err == nil {
			q := u.Query()
			q.Set("id_token_hint", sess.IDToken)
			q.Set("post_logout_redirect_uri", target)
			u.RawQuery = q.Encode()
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "authenticated": false})
		return
	}
	roles := sess.Roles
	if roles == nil {
		roles = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":       true,
		"authenticated": true,
		"sub":           sess.Sub,
		"email":         sess.Email,
		"username":      sess.Username,
		"roles":         roles,
		"early_bird":    s.isEarlybird(sess),
	})
}

var userCodeRE = regexp.MustCompile(`^[A-Z0-9-]{4,32}$`)

// cookieDomainRE matches an optional session-cookie Domain such as ".playos.dev".
var cookieDomainRE = regexp.MustCompile(`^\.[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func normalizeUserCode(raw string) string {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if !userCodeRE.MatchString(c) {
		return ""
	}
	return c
}

type activateView struct {
	SignedIn  bool
	Username  string
	Email     string
	Error     string
	Code      string
	Lang      string
	LangEnURL string
	LangDeURL string
}

var activateTmpl = template.Must(template.New("activate").Funcs(template.FuncMap{
	"t": webText,
}).Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{t .Lang "activate.title"}}</title>
<meta name="theme-color" content="#06142e">
<link rel="stylesheet" href="/assets/tokens.css?v=1">
<link rel="stylesheet" href="/assets/style.css?v=8">
<link rel="stylesheet" href="/assets/auth.css?v=3">
</head>
<body>
<main class="auth-main activate-auth">
  <div class="wrap activate-layout">
    <div class="activate-brand-wrap">
      <a class="activate-brand" href="/">
        <svg class="activate-logo" viewBox="0 0 48 48" aria-hidden="true">
          <defs>
            <linearGradient id="playos-g" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stop-color="#8fdcff"/>
              <stop offset="0.5" stop-color="#38b6ff"/>
              <stop offset="1" stop-color="#8ea6ff"/>
            </linearGradient>
          </defs>
          <rect x="2" y="2" width="44" height="44" rx="12" fill="url(#playos-g)"/>
          <rect x="2.5" y="2.5" width="43" height="43" rx="11.5" fill="none" stroke="#ffffff" stroke-opacity="0.28"/>
          <path d="M18.5 14.5v19l16-9.5z" fill="#041226"/>
        </svg>
        <span class="activate-brand-text">
          <span class="activate-brand-name">Play<span class="activate-brand-accent">OS</span></span>
          <span class="activate-brand-sub">{{t .Lang "activate.brand_sub"}}</span>
        </span>
      </a>
    </div>
    <div class="auth-card">
      <p class="section-kicker">{{t .Lang "activate.kicker"}}</p>
      <h1>{{t .Lang "activate.h1"}}</h1>
      {{if .SignedIn}}
      <p class="auth-sub">{{t .Lang "activate.signed_in_as"}} <strong>{{.Username}}</strong>{{if .Email}} ({{.Email}}){{end}}.</p>
      {{else}}
      <p class="auth-sub">{{t .Lang "activate.sub_signed_out"}}</p>
      {{end}}
      {{if .Error}}<p class="auth-status auth-status-error" role="alert">{{.Error}}</p>{{end}}
      <form method="get" action="/activate">
        <input type="hidden" name="lang" value="{{.Lang}}">
        <div class="field">
          <label for="user-code">{{t .Lang "activate.code_label"}}</label>
          <input type="text" id="user-code" name="user_code" value="{{.Code}}" placeholder="ABCD-EFGH" autocomplete="off" autocapitalize="characters" required>
        </div>
        <button type="submit" class="btn btn-primary btn-block">{{t .Lang "activate.continue"}}</button>
      </form>
      {{if .SignedIn}}
      <p class="auth-note"><a href="/auth/logout">{{t .Lang "activate.sign_out"}}</a></p>
      {{else}}
      <p class="auth-note"><a href="/auth/login?next=%2Factivate">{{t .Lang "activate.sign_in"}}</a></p>
      {{end}}
    </div>
    <div class="activate-footer">
      <span class="activate-footer-mark">PlayOS</span>
      <span>{{t .Lang "activate.footer_tagline"}}</span>
      <span class="lang-switcher">
        <span class="lang-switcher-label">{{t .Lang "activate.language"}}</span>
        <a href="{{.LangEnURL}}" hreflang="en" lang="en">English</a>
        <a href="{{.LangDeURL}}" hreflang="de" lang="de">Deutsch</a>
      </span>
    </div>
  </div>
</main>
</body>
</html>`))

func activateLangURL(r *http.Request, code, lang string) string {
	q := url.Values{}
	if code != "" {
		q.Set("user_code", code)
	}
	q.Set("lang", lang)
	return "/activate?" + q.Encode()
}

func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("user_code")
	lang := webLocaleFor(r)
	sess := s.currentSession(r)
	// Sprint 182: an Early Bird account cannot link a console — explicit blocked
	// page (with or without a code) instead of the Keycloak device verification.
	if sess != nil && s.isEarlybird(sess) {
		s.renderActivateBlocked(w, r, sess, normalizeUserCode(raw), lang)
		return
	}
	if raw == "" {
		view := activateView{SignedIn: sess != nil, Lang: lang,
			LangEnURL: activateLangURL(r, "", "en"), LangDeURL: activateLangURL(r, "", "de")}
		if sess != nil {
			view.Username = sess.Username
			if view.Username == "" {
				view.Username = sess.Email
			}
			view.Email = sess.Email
		}
		s.setLocaleCookie(w, lang)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := activateTmpl.Execute(w, view); err != nil {
			http.Error(w, "template error", http.StatusInternalServerError)
		}
		return
	}
	code := normalizeUserCode(raw)
	if code == "" {
		view := activateView{Error: webText(lang, "activate.error_invalid_code"), Lang: lang,
			LangEnURL: activateLangURL(r, "", "en"), LangDeURL: activateLangURL(r, "", "de")}
		if sess != nil {
			view.SignedIn = true
			view.Username = sess.Username
			view.Email = sess.Email
		}
		s.setLocaleCookie(w, lang)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = activateTmpl.Execute(w, view)
		return
	}
	if sess == nil {
		next := "/activate?user_code=" + url.QueryEscape(code)
		if lang != "en" {
			next += "&lang=" + lang
		}
		http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(next), http.StatusFound)
		return
	}
	u, err := url.Parse(s.cfg.DeviceVerifyURL)
	if err != nil {
		s.renderError(w, r, webText(lang, "activate.error_misconfigured"))
		return
	}
	q := u.Query()
	q.Set("user_code", code)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) currentSession(r *http.Request) *session {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[c.Value]
	if sess == nil {
		return nil
	}
	if s.cfg.Now().After(sess.ExpiresAt) {
		delete(s.sessions, c.Value)
		return nil
	}
	return sess
}

func cleanNext(raw string) string {
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsAny(raw, "\r\n\\") {
		return "/"
	}
	return raw
}

func (s *Server) origin() string {
	u, err := url.Parse(s.cfg.RedirectURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) setStateCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    value,
		Path:     "/auth",
		MaxAge:   int(stateTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    "",
		Path:     "/auth",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) signState(payload []byte) string {
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.cfg.SessionKey)
	mac.Write([]byte(enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) readStateCookie(r *http.Request) (statePayload, error) {
	var out statePayload
	c, err := r.Cookie(stateCookieName)
	if err != nil || c.Value == "" {
		return out, errors.New("missing state cookie")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return out, errors.New("malformed state cookie")
	}
	mac := hmac.New(sha256.New, s.cfg.SessionKey)
	mac.Write([]byte(parts[0]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(want, got) {
		return out, errors.New("invalid state signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (s *Server) exchangeToken(r *http.Request, form url.Values) (tokenResponse, error) {
	var out tokenResponse
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.cfg.TokenURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("token endpoint unreachable")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("token exchange rejected (%d)", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("invalid token response")
	}
	if out.IDToken == "" {
		return out, fmt.Errorf("token response has no id_token")
	}
	return out, nil
}

var errorTmpl = template.Must(template.New("err").Funcs(template.FuncMap{
	"t": webText,
}).Parse(`<!doctype html><html lang="{{.Lang}}"><head><meta charset="utf-8"><title>{{t .Lang "error.title"}}</title><link rel="stylesheet" href="/assets/auth.css"></head><body><main class="auth-main"><div class="wrap auth-layout"><div class="auth-card"><h1>{{t .Lang "error.h1"}}</h1><p class="auth-status auth-status-error" role="alert">{{.Msg}}</p><p class="auth-note"><a href="/auth/login">{{t .Lang "error.retry"}}</a></p></div></div></main></body></html>`))

type errorView struct {
	Lang string
	Msg  string
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, msg string) {
	lang := "en"
	if r != nil {
		lang = webLocaleFor(r)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = errorTmpl.Execute(w, errorView{Lang: lang, Msg: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
