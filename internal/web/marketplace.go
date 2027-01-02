// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Sprint 147: publisher console proxy to the marketplace API. Every route reads
// the server-side BFF session, refreshes the access token via accessTokenFor and
// forwards the bearer token upstream; the browser never receives a token.

var (
	marketIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	marketVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	// Sprint 177: store-hosted screenshot media names (mirrors marketplaced).
	mediaNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}\.(png|jpg|jpeg)$`)
)

func validMarketID(s string) bool      { return marketIDRe.MatchString(s) }
func validMarketVersion(s string) bool { return marketVersionRe.MatchString(s) }
func validMarketChannel(s string) bool {
	return s == "dev" || s == "beta" || s == "prod"
}

func validMediaName(s string) bool { return mediaNameRe.MatchString(s) }

// mediaProxyMaxBytes caps a screenshot upload body through the BFF (marketplaced
// enforces the real PLAYOS_MARKETPLACE_MAX_MEDIA_BYTES limit; default 5 MiB).
const mediaProxyMaxBytes = 10 * 1024 * 1024

func validAuditKind(s string) bool {
	return s == "channel_publish" || s == "channel_unpublish" || s == "metadata_update" ||
		s == "app_metadata_update" || s == "featured_update" ||
		s == "media_upload" || s == "media_delete"
}

// requireMarketplaceSession enforces a signed-in session, same-origin writes and
// the publisher/admin (or admin-only) role before any marketplace call.
func (s *Server) requireMarketplaceSession(w http.ResponseWriter, r *http.Request, adminOnly bool) (*session, bool) {
	sess := s.currentSession(r)
	if sess == nil {
		s.writeJSONError(w, http.StatusUnauthorized, "auth_required", "sign in required")
		return nil, false
	}
	if !s.sameOriginWrite(w, r) {
		return nil, false
	}
	if adminOnly {
		if !s.hasSessionRole(sess, "admin") {
			s.writeJSONError(w, http.StatusForbidden, "forbidden_publisher", "admin role required")
			return nil, false
		}
		return sess, true
	}
	if !s.hasSessionRole(sess, "publisher") && !s.hasSessionRole(sess, "admin") {
		s.writeJSONError(w, http.StatusForbidden, "forbidden_publisher", "publisher role required")
		return nil, false
	}
	return sess, true
}

func (s *Server) marketplaceBase(w http.ResponseWriter) (string, bool) {
	base := strings.TrimRight(strings.TrimSpace(s.cfg.MarketplaceURL), "/")
	if base == "" {
		s.writeJSONError(w, http.StatusServiceUnavailable, "unsupported", "marketplace service is not configured")
		return "", false
	}
	return base, true
}

func (s *Server) marketplaceTransportError(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		s.writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "upload exceeds size limit")
		return
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Timeout() {
		s.writeJSONError(w, http.StatusGatewayTimeout, "offline", "marketplace service timed out")
		return
	}
	s.writeJSONError(w, http.StatusBadGateway, "offline", "marketplace service unreachable")
}

func copyMarketplaceResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

func (s *Server) readJSONBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "expected application/json")
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return nil, false
		}
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return nil, false
	}
	return data, true
}

// marketplaceForward proxies a JSON (or empty) request to the marketplace and streams the response.
func (s *Server) marketplaceForward(w http.ResponseWriter, r *http.Request, sess *session, method, upstreamPath string, body []byte) {
	contentType := ""
	if body != nil {
		contentType = "application/json"
	}
	s.marketplaceForwardRaw(w, r, sess, method, upstreamPath, contentType, body)
}

func (s *Server) marketplaceForwardRaw(w http.ResponseWriter, r *http.Request, sess *session, method, upstreamPath, contentType string, body []byte) {
	base, ok := s.marketplaceBase(w)
	if !ok {
		return
	}
	token, err := s.accessTokenFor(sess)
	if err != nil {
		s.writeJSONError(w, http.StatusUnauthorized, "auth_required", "sign in required")
		return
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), method, base+upstreamPath, rdr)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "io", "request failed")
		return
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		s.marketplaceTransportError(w, err)
		return
	}
	defer resp.Body.Close()
	copyMarketplaceResponse(w, r, resp)
}

// Sprint 177: publisher media proxy. The browser PUTs a PNG/JPEG body to
// /publisher/api/marketplace/apps/{app}/media/{name}; the BFF forwards it to
// marketplaced with the session bearer token (never exposed to the browser).
func (s *Server) marketplaceMediaTarget(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	app := r.PathValue("app")
	name := r.PathValue("name")
	if !validMarketID(app) || !validMediaName(name) {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid app id or media name")
		return "", "", false
	}
	return app, name, true
}

func (s *Server) handlePublisherMarketplaceMediaUpload(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, name, ok := s.marketplaceMediaTarget(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mediaProxyMaxBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "upload exceeds size limit")
			return
		}
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "cannot read upload")
		return
	}
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	s.marketplaceForwardRaw(w, r, sess, http.MethodPut,
		"/api/v1/marketplace/apps/"+url.PathEscape(app)+"/media/"+url.PathEscape(name), contentType, body)
}

func (s *Server) handlePublisherMarketplaceMediaDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, name, ok := s.marketplaceMediaTarget(w, r)
	if !ok {
		return
	}
	s.marketplaceForwardRaw(w, r, sess, http.MethodDelete,
		"/api/v1/marketplace/apps/"+url.PathEscape(app)+"/media/"+url.PathEscape(name), "", nil)
}

func (s *Server) packageTarget(w http.ResponseWriter, r *http.Request) (string, string, string, bool) {
	app := r.PathValue("app")
	ver := r.PathValue("ver")
	ch := r.PathValue("ch")
	if !validMarketID(app) || !validMarketVersion(ver) {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid app id or version")
		return "", "", "", false
	}
	if ch != "" && !validMarketChannel(ch) {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "channel must be dev, beta or prod")
		return "", "", "", false
	}
	return app, ver, ch, true
}

func (s *Server) handlePublisherMarketplacePackagesList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	path := "/api/v1/marketplace/packages"
	if status := strings.TrimSpace(r.URL.Query().Get("status")); status != "" {
		if status != "draft" && status != "published" && status != "unpublished" {
			s.writeJSONError(w, http.StatusBadRequest, "bad_request", "status must be draft, published or unpublished")
			return
		}
		path += "?status=" + url.QueryEscape(status)
	}
	s.marketplaceForward(w, r, sess, http.MethodGet, path, nil)
}

func (s *Server) handlePublisherMarketplaceUpload(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	base, ok := s.marketplaceBase(w)
	if !ok {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "expected multipart/form-data upload")
		return
	}
	token, err := s.accessTokenFor(sess)
	if err != nil {
		s.writeJSONError(w, http.StatusUnauthorized, "auth_required", "sign in required")
		return
	}
	limit := s.cfg.MaxUploadBytes
	if limit <= 0 {
		limit = 1 << 30
	}
	body := http.MaxBytesReader(w, r.Body, limit+2*1024*1024)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, base+"/api/v1/marketplace/packages", body)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "io", "request failed")
		return
	}
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if r.ContentLength > 0 {
		req.ContentLength = r.ContentLength
	}
	// Uploads can take minutes on slow links; reuse the configured transport with
	// a bounded, longer timeout instead of the 10 s JSON client timeout.
	client := &http.Client{Transport: s.cfg.HTTPClient.Transport, Timeout: 15 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		s.marketplaceTransportError(w, err)
		return
	}
	defer resp.Body.Close()
	copyMarketplaceResponse(w, r, resp)
}

func (s *Server) handlePublisherMarketplacePackageDetail(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, ver, _, ok := s.packageTarget(w, r)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodGet, "/api/v1/marketplace/packages/"+url.PathEscape(app)+"/"+url.PathEscape(ver), nil)
}

func (s *Server) handlePublisherMarketplacePublish(w http.ResponseWriter, r *http.Request) {
	s.handlePublisherMarketplacePublishAction(w, r, true)
}

func (s *Server) handlePublisherMarketplaceUnpublish(w http.ResponseWriter, r *http.Request) {
	s.handlePublisherMarketplacePublishAction(w, r, false)
}

func (s *Server) handlePublisherMarketplacePublishAction(w http.ResponseWriter, r *http.Request, publish bool) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, ver, _, ok := s.packageTarget(w, r)
	if !ok {
		return
	}
	action := "unpublish"
	if publish {
		action = "publish"
	}
	s.marketplaceForward(w, r, sess, http.MethodPost,
		"/api/v1/marketplace/packages/"+url.PathEscape(app)+"/"+url.PathEscape(ver)+"/"+action, nil)
}

func (s *Server) handlePublisherMarketplaceChannels(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, ver, _, ok := s.packageTarget(w, r)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodGet,
		"/api/v1/marketplace/packages/"+url.PathEscape(app)+"/"+url.PathEscape(ver)+"/channels", nil)
}

func (s *Server) handlePublisherMarketplaceChannelPublish(w http.ResponseWriter, r *http.Request) {
	s.handlePublisherMarketplaceChannelAction(w, r, true)
}

func (s *Server) handlePublisherMarketplaceChannelUnpublish(w http.ResponseWriter, r *http.Request) {
	s.handlePublisherMarketplaceChannelAction(w, r, false)
}

func (s *Server) handlePublisherMarketplaceChannelAction(w http.ResponseWriter, r *http.Request, publish bool) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, ver, ch, ok := s.packageTarget(w, r)
	if !ok {
		return
	}
	if ch == "" {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "channel is required")
		return
	}
	action := "unpublish"
	if publish {
		action = "publish"
	}
	s.marketplaceForward(w, r, sess, http.MethodPost,
		"/api/v1/marketplace/packages/"+url.PathEscape(app)+"/"+url.PathEscape(ver)+"/channels/"+ch+"/"+action, nil)
}

func (s *Server) handlePublisherMarketplaceMetadata(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app, ver, _, ok := s.packageTarget(w, r)
	if !ok {
		return
	}
	body, ok := s.readJSONBody(w, r, 64*1024)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodPut,
		"/api/v1/marketplace/packages/"+url.PathEscape(app)+"/"+url.PathEscape(ver)+"/metadata", body)
}

func (s *Server) handlePublisherMarketplaceAppView(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app := r.PathValue("app")
	if !validMarketID(app) {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid app id")
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodGet, "/api/v1/marketplace/apps/"+url.PathEscape(app), nil)
}

func (s *Server) handlePublisherMarketplaceAppMeta(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, false)
	if !ok {
		return
	}
	app := r.PathValue("app")
	if !validMarketID(app) {
		s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid app id")
		return
	}
	body, ok := s.readJSONBody(w, r, 64*1024)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodPut,
		"/api/v1/marketplace/apps/"+url.PathEscape(app)+"/meta", body)
}

// Sprint 149: admin-curated featured list (admin only; PUT requires a JSON body).
func (s *Server) handlePublisherMarketplaceAdminFeaturedGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, true)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodGet, "/api/v1/marketplace/admin/featured", nil)
}

func (s *Server) handlePublisherMarketplaceAdminFeaturedPut(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, true)
	if !ok {
		return
	}
	body, ok := s.readJSONBody(w, r, 16*1024)
	if !ok {
		return
	}
	s.marketplaceForward(w, r, sess, http.MethodPut, "/api/v1/marketplace/admin/featured", body)
}

func (s *Server) handlePublisherMarketplaceAudit(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireMarketplaceSession(w, r, true)
	if !ok {
		return
	}
	q := url.Values{}
	for _, key := range []string{"app_id", "version", "actor_sub"} {
		if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
			q.Set(key, v)
		}
	}
	if kind := strings.TrimSpace(r.URL.Query().Get("kind")); kind != "" {
		if !validAuditKind(kind) {
			s.writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid audit kind")
			return
		}
		q.Set("kind", kind)
	}
	for _, key := range []string{"limit", "offset"} {
		if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
			q.Set(key, v)
		}
	}
	path := "/api/v1/marketplace/admin/audit"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	s.marketplaceForward(w, r, sess, http.MethodGet, path, nil)
}
