// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// loginRoles drives the full OIDC login flow with the given mock realm roles
// and returns the session cookie plus the callback redirect target.
func loginRoles(t *testing.T, ts *httptest.Server, m *mockOIDC, roles []string, next string) (*http.Cookie, string) {
	t.Helper()
	m.mu.Lock()
	m.roles = roles
	m.mu.Unlock()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := noRedirect.Get(ts.URL + "/auth/login?next=" + url.QueryEscape(next))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	m.mu.Lock()
	m.challenge = q.Get("code_challenge")
	m.nonce = q.Get("nonce")
	m.mu.Unlock()
	state := q.Get("state")
	var stateCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == stateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("missing state cookie")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/auth/callback?code=test-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(stateCookie)
	cbResp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(cbResp.Body)
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback status = %d body=%s", cbResp.StatusCode, body)
	}
	var sessionCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("missing session cookie")
	}
	return sessionCookie, cbResp.Header.Get("Location")
}

func getWithSession(t *testing.T, ts *httptest.Server, cookie *http.Cookie, path string) (*http.Response, string) {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// Sprint 176: an Early Bird session lands on /welcome after login, and every
// account route is parked behind it.
func TestEarlybirdParkedOnWelcome(t *testing.T) {
	_, m, ts := newTestServer(t)
	cookie, loc := loginRoles(t, ts, m, []string{"player", "earlybird"}, "/activate?user_code=ABCD-EFGH")
	if loc != "/activate?user_code=ABCD-EFGH" {
		t.Fatalf("earlybird callback redirect = %q (want the activation URL, which renders the blocked page)", loc)
	}

	for _, path := range []string{"/", "/publisher", "/publisher/", "/licenses.html", "/auth/login", "/auth/register", "/index.html"} {
		resp, body := getWithSession(t, ts, cookie, path)
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/welcome" {
			t.Fatalf("earlybird %s = %d %q (want 302 /welcome)", path, resp.StatusCode, resp.Header.Get("Location"))
		}
		_ = body
	}

	resp, body := getWithSession(t, ts, cookie, "/publisher/api/me")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("earlybird publisher api = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"code":"earlybird"`) {
		t.Fatalf("earlybird publisher api body = %s", body)
	}

	resp, body = getWithSession(t, ts, cookie, "/welcome")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("welcome status = %d", resp.StatusCode)
	}
	for _, want := range []string{"Welcome to PlayOSUniverse", "Early Bird", "player", "coming soon", "Sign out"} {
		if !strings.Contains(body, want) {
			t.Fatalf("welcome page missing %q: %s", want, body)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("welcome Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}

	resp, body = getWithSession(t, ts, cookie, "/welcome?lang=de")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Willkommen bei PlayOSUniverse") {
		t.Fatalf("welcome de = %d %s", resp.StatusCode, body)
	}

	resp, body = getWithSession(t, ts, cookie, "/auth/session")
	var sess map[string]any
	if err := json.Unmarshal([]byte(body), &sess); err != nil {
		t.Fatalf("session json: %v %s", err, body)
	}
	if sess["authenticated"] != true || sess["early_bird"] != true {
		t.Fatalf("earlybird session = %v", sess)
	}

	// Static assets stay reachable (404 here because the temp site has none).
	resp, _ = getWithSession(t, ts, cookie, "/assets/tokens.css?v=1")
	if resp.StatusCode == http.StatusFound {
		t.Fatalf("assets should not redirect for earlybird: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Logout stays reachable.
	resp, _ = getWithSession(t, ts, cookie, "/auth/logout")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
}

// admin and publisher are capability roles and bypass the Early Bird gate.
func TestEarlybirdAdminAndPublisherBypass(t *testing.T) {
	_, m, ts := newTestServer(t)

	adminCookie, loc := loginRoles(t, ts, m, []string{"player", "earlybird", "admin"}, "/activate?user_code=ABCD-EFGH")
	if loc != "/activate?user_code=ABCD-EFGH" {
		t.Fatalf("admin callback redirect = %q", loc)
	}
	resp, body := getWithSession(t, ts, adminCookie, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "PlayOS") {
		t.Fatalf("admin / = %d %s", resp.StatusCode, body)
	}
	resp, _ = getWithSession(t, ts, adminCookie, "/welcome")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("admin /welcome = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body = getWithSession(t, ts, adminCookie, "/auth/session")
	var sess map[string]any
	if err := json.Unmarshal([]byte(body), &sess); err != nil {
		t.Fatal(err)
	}
	if sess["early_bird"] != false {
		t.Fatalf("admin session early_bird = %v", sess["early_bird"])
	}

	pubCookie, loc := loginRoles(t, ts, m, []string{"player", "earlybird", "publisher"}, "/publisher")
	if loc != "/publisher" {
		t.Fatalf("publisher callback redirect = %q", loc)
	}
	resp, body = getWithSession(t, ts, pubCookie, "/publisher")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Become a PlayOS publisher") {
		t.Fatalf("publisher /publisher = %d %s", resp.StatusCode, body)
	}
}

func TestWelcomeSignedOutRedirectsToLogin(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, _ := getWithSession(t, ts, nil, "/welcome")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("signed-out /welcome = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "/auth/login?next=%2Fwelcome" {
		t.Fatalf("signed-out /welcome redirect = %q", got)
	}
}

// Sprint 182: an Early Bird account cannot link a console — /activate renders an
// explicit blocked page (en/de) instead of redirecting to the device verification.
func TestEarlybirdActivateBlockedPage(t *testing.T) {
	_, m, ts := newTestServer(t)
	cookie, _ := loginRoles(t, ts, m, []string{"player", "earlybird"}, "/welcome")

	resp, body := getWithSession(t, ts, cookie, "/activate?user_code=ABCD-EFGH")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("earlybird /activate status = %d body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{
		"Activation blocked", "Early Bird", "player", "ABCD-EFGH",
		"/auth/logout?next=", "/auth/register?next=", "https://playos.dev/",
		"Switch account", "Create a new account",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("blocked page missing %q: %s", want, body)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("blocked Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}

	resp, body = getWithSession(t, ts, cookie, "/activate?user_code=ABCD-EFGH&lang=de")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Aktivierung blockiert") {
		t.Fatalf("earlybird /activate de = %d %s", resp.StatusCode, body)
	}

	// /activate without a code is blocked too, and keeps the language switcher.
	resp, body = getWithSession(t, ts, cookie, "/activate")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Activation blocked") {
		t.Fatalf("earlybird /activate (no code) = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "/activate?lang=en") {
		t.Fatalf("blocked page missing language links: %s", body)
	}

	// Signed-out /activate still redirects to login, not the blocked page.
	resp, _ = getWithSession(t, ts, nil, "/activate?user_code=ABCD-EFGH")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?next=") {
		t.Fatalf("signed-out /activate = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// An approved (non-earlybird) account still goes to the Keycloak verification.
	okCookie, _ := loginRoles(t, ts, m, []string{"player"}, "/activate?user_code=ABCD-EFGH")
	resp, _ = getWithSession(t, ts, okCookie, "/activate?user_code=ABCD-EFGH")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), m.issuer+"/device?") {
		t.Fatalf("approved /activate = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
