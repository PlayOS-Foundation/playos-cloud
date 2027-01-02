// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func (s *Server) hasSessionRole(sess *session, role string) bool {
	if sess == nil {
		return false
	}
	for _, r := range sess.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func (s *Server) writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": map[string]string{"code": code, "message": message},
	})
}

func (s *Server) handlePublisherPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/publisher" && r.URL.Path != "/publisher/" {
		s.writeJSONError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	path := filepath.Join(s.siteDir(), "publish.html")
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, path)
}

// publisherAPIRoutes matches every known /publisher/api path shape so unmatched
// requests (wrong method or unknown path) answer JSON 405/404 instead of the
// HTML page handler matching the /publisher/ subtree.
var publisherAPIRoutes = []*regexp.Regexp{
	regexp.MustCompile(`^/publisher/api/(me|apply|admin/applications)$`),
	regexp.MustCompile(`^/publisher/api/admin/applications/[0-9]+/(approve|reject)$`),
	regexp.MustCompile(`^/publisher/api/marketplace/(packages|admin/audit|admin/featured)$`),
	regexp.MustCompile(`^/publisher/api/marketplace/apps/[^/]+(/meta)?$`),
	regexp.MustCompile(`^/publisher/api/marketplace/apps/[^/]+/media/[^/]+$`),
	regexp.MustCompile(`^/publisher/api/marketplace/packages/[^/]+/[^/]+(/metadata|/publish|/unpublish|/channels|/channels/[^/]+/(publish|unpublish))?$`),
}

func (s *Server) handlePublisherAPIFallback(w http.ResponseWriter, r *http.Request) {
	for _, re := range publisherAPIRoutes {
		if re.MatchString(r.URL.Path) {
			s.writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
	}
	s.writeJSONError(w, http.StatusNotFound, "not_found", "not found")
}

// sameOriginWrite guards publisher POST endpoints against cross-site requests.
func (s *Server) sameOriginWrite(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
			s.writeJSONError(w, http.StatusForbidden, "forbidden", "cross-origin request rejected")
			return false
		}
		return true
	}
	if origin != s.origin() {
		s.writeJSONError(w, http.StatusForbidden, "forbidden", "cross-origin request rejected")
		return false
	}
	return true
}

// accessTokenFor returns a valid access token for the session, refreshing it
// once with the refresh_token grant when it is expired or about to expire.
func (s *Server) accessTokenFor(sess *session) (string, error) {
	s.mu.Lock()
	access, refresh, exp := sess.AccessToken, sess.RefreshToken, sess.AccessExp
	s.mu.Unlock()
	if access != "" && (exp.IsZero() || s.cfg.Now().Before(exp.Add(-30*time.Second))) {
		return access, nil
	}
	if refresh == "" {
		return "", errAuthRequired
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", s.cfg.ClientID)
	form.Set("refresh_token", refresh)
	req, err := http.NewRequest(http.MethodPost, s.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errAuthRequired
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", errAuthRequired
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", errAuthRequired
	}
	var out tokenResponse
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", errAuthRequired
	}
	newExp := s.cfg.Now().Add(5 * time.Minute)
	if out.ExpiresIn > 0 {
		newExp = s.cfg.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	var newRoles []string
	var newUsername, newEmail string
	if out.IDToken != "" {
		if claims, verr := s.verifyIDToken(out.IDToken, ""); verr == nil {
			newRoles = rolesFromClaims(claims)
			newUsername = claims.PreferredUsername
			newEmail = claims.Email
		}
	}
	s.mu.Lock()
	sess.AccessToken = out.AccessToken
	sess.AccessExp = newExp
	if out.RefreshToken != "" {
		sess.RefreshToken = out.RefreshToken
	}
	if out.IDToken != "" {
		sess.IDToken = out.IDToken
	}
	if newRoles != nil {
		sess.Roles = newRoles
	}
	if newUsername != "" {
		sess.Username = newUsername
	}
	if newEmail != "" {
		sess.Email = newEmail
	}
	s.mu.Unlock()
	return out.AccessToken, nil
}

var errAuthRequired = &authError{}

type authError struct{}

func (e *authError) Error() string { return "auth_required" }

func (s *Server) publisherProxy(w http.ResponseWriter, r *http.Request, sess *session, method, path string, body []byte) {
	if s.cfg.AccountdURL == "" {
		s.writeJSONError(w, http.StatusServiceUnavailable, "unsupported", "publisher service is not configured")
		return
	}
	token, err := s.accessTokenFor(sess)
	if err != nil {
		s.writeJSONError(w, http.StatusUnauthorized, "auth_required", "sign in required")
		return
	}
	target := strings.TrimRight(s.cfg.AccountdURL, "/") + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), method, target, rdr)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "io", "request failed")
		return
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		s.writeJSONError(w, http.StatusBadGateway, "offline", "publisher service unreachable")
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) requirePublisherSession(w http.ResponseWriter, r *http.Request) (*session, bool) {
	sess := s.currentSession(r)
	if sess == nil {
		s.writeJSONError(w, http.StatusUnauthorized, "auth_required", "sign in required")
		return nil, false
	}
	if !s.sameOriginWrite(w, r) {
		return nil, false
	}
	return sess, true
}

func (s *Server) handlePublisherMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requirePublisherSession(w, r)
	if !ok {
		return
	}
	s.publisherProxy(w, r, sess, http.MethodGet, "/api/v1/publisher/application", nil)
}

func (s *Server) handlePublisherApply(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requirePublisherSession(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
	if err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	s.publisherProxy(w, r, sess, http.MethodPost, "/api/v1/publisher/applications", body)
}

func (s *Server) handlePublisherAdminList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requirePublisherSession(w, r)
	if !ok {
		return
	}
	if !s.hasSessionRole(sess, "admin") {
		s.writeJSONError(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	q := url.Values{}
	for _, key := range []string{"status", "limit", "offset", "query"} {
		if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
			q.Set(key, v)
		}
	}
	path := "/api/v1/publisher/applications"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	s.publisherProxy(w, r, sess, http.MethodGet, path, nil)
}

func (s *Server) publisherApplicationID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if id == "" || len(id) > 18 {
		s.writeJSONError(w, http.StatusNotFound, "not_found", "application not found")
		return "", false
	}
	for _, ch := range id {
		if ch < '0' || ch > '9' {
			s.writeJSONError(w, http.StatusNotFound, "not_found", "application not found")
			return "", false
		}
	}
	return id, true
}

func (s *Server) handlePublisherAdminApprove(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requirePublisherSession(w, r)
	if !ok {
		return
	}
	if !s.hasSessionRole(sess, "admin") {
		s.writeJSONError(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	id, ok := s.publisherApplicationID(w, r)
	if !ok {
		return
	}
	s.publisherProxy(w, r, sess, http.MethodPost, "/api/v1/publisher/applications/"+id+"/approve", []byte{})
}

func (s *Server) handlePublisherAdminReject(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requirePublisherSession(w, r)
	if !ok {
		return
	}
	if !s.hasSessionRole(sess, "admin") {
		s.writeJSONError(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	id, ok := s.publisherApplicationID(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*1024))
	if err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		body = []byte("{}")
	}
	s.publisherProxy(w, r, sess, http.MethodPost, "/api/v1/publisher/applications/"+id+"/reject", body)
}
