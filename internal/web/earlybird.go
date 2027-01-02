// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// Sprint 176: Early Bird accounts. Every self-registration gets the realm role
// "earlybird" (via the default-roles composite) and is parked on a
// welcome/coming-soon page until PlayOSUniverse opens. admin and publisher are
// capability roles and bypass the gate.

// isEarlybird reports whether the session is an Early Bird account that must be
// parked on /welcome. admin and publisher bypass the gate.
func (s *Server) isEarlybird(sess *session) bool {
	if sess == nil || !s.hasSessionRole(sess, "earlybird") {
		return false
	}
	if s.hasSessionRole(sess, "admin") || s.hasSessionRole(sess, "publisher") {
		return false
	}
	return true
}

// gateEarlybird keeps Early Bird sessions on /welcome: the welcome page, static
// assets, health, session and logout stay reachable; publisher API calls get a
// JSON 403 and every other path redirects to the welcome page.
func (s *Server) gateEarlybird(w http.ResponseWriter, r *http.Request) bool {
	sess := s.currentSession(r)
	if !s.isEarlybird(sess) {
		return false
	}
	p := r.URL.Path
	if p == "/welcome" || p == "/welcome/" || p == "/healthz" || p == "/auth/session" ||
		p == "/auth/logout" || strings.HasPrefix(p, "/assets/") {
		return false
	}
	// Sprint 182: /activate handles Early Bird itself with an explicit blocked page.
	if p == "/activate" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		return false
	}
	if strings.HasPrefix(p, "/publisher/api/") {
		s.writeJSONError(w, http.StatusForbidden, "earlybird",
			"Early Bird accounts are not active yet — PlayOSUniverse is coming soon.")
		return true
	}
	http.Redirect(w, r, "/welcome", http.StatusFound)
	return true
}

type welcomeView struct {
	Username  string
	Email     string
	Lang      string
	LangEnURL string
	LangDeURL string
}

var welcomeTmpl = template.Must(template.New("welcome").Funcs(template.FuncMap{
	"t": webText,
}).Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{t .Lang "welcome.title"}}</title>
<meta name="theme-color" content="#06142e">
<link rel="stylesheet" href="/assets/tokens.css?v=1">
<link rel="stylesheet" href="/assets/style.css?v=8">
<link rel="stylesheet" href="/assets/auth.css?v=3">
<style>
.welcome-list { margin: 10px 0 0; padding-left: 20px; }
.welcome-list li { margin: 4px 0; }
.welcome-actions { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 18px; }
.welcome-actions .btn { text-decoration: none; display: inline-flex; align-items: center; justify-content: center; }
</style>
</head>
<body>
<main class="auth-main activate-auth">
  <div class="wrap activate-layout">
    <div class="activate-brand-wrap">
      <a class="activate-brand" href="https://playos.dev/">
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
          <span class="activate-brand-sub">{{t .Lang "welcome.brand_sub"}}</span>
        </span>
      </a>
    </div>
    <div class="auth-card">
      <p class="section-kicker">{{t .Lang "welcome.kicker"}}</p>
      <h1>{{t .Lang "welcome.h1"}}</h1>
      <p class="auth-sub">{{t .Lang "welcome.signed_in_as"}} <strong>{{.Username}}</strong>{{if .Email}} ({{.Email}}){{end}}.</p>
      <p class="auth-sub">{{t .Lang "welcome.thanks"}}</p>
      <p class="auth-sub">{{t .Lang "welcome.soon"}}</p>
      <ul class="auth-sub welcome-list">
        <li>{{t .Lang "welcome.coming_store"}}</li>
        <li>{{t .Lang "welcome.coming_devices"}}</li>
        <li>{{t .Lang "welcome.coming_saves"}}</li>
        <li>{{t .Lang "welcome.coming_trophies"}}</li>
        <li>{{t .Lang "welcome.coming_publishers"}}</li>
      </ul>
      <p class="auth-note">{{t .Lang "welcome.no_action"}}</p>
      <div class="welcome-actions">
        <a class="btn btn-primary" href="/auth/logout">{{t .Lang "welcome.sign_out"}}</a>
        <a class="btn" href="https://playos.dev/">{{t .Lang "welcome.back_site"}}</a>
      </div>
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

// Sprint 182: activation blocked page for Early Bird accounts. Shown instead of
// redirecting to the Keycloak device verification page, so the console can never
// be linked to an account without account features.
type activateBlockedView struct {
	Username  string
	Email     string
	Code      string
	Lang      string
	LangEnURL string
	LangDeURL string
	SwitchURL string
	CreateURL string
	SiteURL   string
}

var activateBlockedTmpl = template.Must(template.New("activateBlocked").Funcs(template.FuncMap{
	"t": webText,
}).Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{t .Lang "activate.blocked_title"}}</title>
<meta name="theme-color" content="#06142e">
<link rel="stylesheet" href="/assets/tokens.css?v=1">
<link rel="stylesheet" href="/assets/style.css?v=8">
<link rel="stylesheet" href="/assets/auth.css?v=3">
<style>
.welcome-actions { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 18px; }
.welcome-actions .btn { text-decoration: none; display: inline-flex; align-items: center; justify-content: center; }
</style>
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
      <p class="section-kicker">{{t .Lang "activate.blocked_kicker"}}</p>
      <h1>{{t .Lang "activate.blocked_h1"}}</h1>
      <p class="auth-sub">{{t .Lang "activate.signed_in_as"}} <strong>{{.Username}}</strong>{{if .Email}} ({{.Email}}){{end}}.</p>
      <p class="auth-status auth-status-error" role="alert">{{t .Lang "activate.blocked_reason"}}</p>
      {{if .Code}}<p class="auth-sub">{{t .Lang "activate.blocked_code"}}: <strong>{{.Code}}</strong></p>{{end}}
      <p class="auth-sub">{{t .Lang "activate.blocked_hint"}}</p>
      <div class="welcome-actions">
        <a class="btn btn-primary" href="{{.SwitchURL}}">{{t .Lang "activate.blocked_switch"}}</a>
        <a class="btn" href="{{.CreateURL}}">{{t .Lang "activate.blocked_create"}}</a>
        <a class="btn" href="{{.SiteURL}}">{{t .Lang "activate.blocked_back"}}</a>
      </div>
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

func (s *Server) renderActivateBlocked(w http.ResponseWriter, r *http.Request, sess *session, code, lang string) {
	username := sess.Username
	if username == "" {
		username = sess.Email
	}
	q := url.Values{}
	if code != "" {
		q.Set("user_code", code)
	}
	if lang != "" && lang != "en" {
		q.Set("lang", lang)
	}
	next := "/activate"
	if enc := q.Encode(); enc != "" {
		next = "/activate?" + enc
	}
	view := activateBlockedView{
		Username:  username,
		Email:     sess.Email,
		Code:      code,
		Lang:      lang,
		LangEnURL: activateLangURL(r, code, "en"),
		LangDeURL: activateLangURL(r, code, "de"),
		SwitchURL: "/auth/logout?next=" + url.QueryEscape(next),
		CreateURL: "/auth/register?next=" + url.QueryEscape(next),
		SiteURL:   "https://playos.dev/",
	}
	s.setLocaleCookie(w, lang)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = activateBlockedTmpl.Execute(w, view)
}

func welcomeLangURL(lang string) string {
	q := url.Values{}
	q.Set("lang", lang)
	return "/welcome?" + q.Encode()
}

func (s *Server) handleWelcome(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/auth/login?next="+url.QueryEscape("/welcome"), http.StatusFound)
		return
	}
	if !s.isEarlybird(sess) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	lang := webLocaleFor(r)
	s.setLocaleCookie(w, lang)
	username := sess.Username
	if username == "" {
		username = sess.Email
	}
	view := welcomeView{
		Username:  username,
		Email:     sess.Email,
		Lang:      lang,
		LangEnURL: welcomeLangURL("en"),
		LangDeURL: welcomeLangURL("de"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := welcomeTmpl.Execute(w, view); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}
