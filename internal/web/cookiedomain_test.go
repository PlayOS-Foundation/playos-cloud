// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"testing"
)

// Sprint 176: an optional session-cookie Domain lets store.playos.dev present
// playos_session to the marketplace pre-launch gate.
func TestSessionCookieDomain(t *testing.T) {
	_, m, ts := newTestServerWith(t, func(cfg *Config) { cfg.CookieDomain = ".playos.dev" })
	cookie, loc := loginRoles(t, ts, m, []string{"player"}, "/")
	if loc != "/" {
		t.Fatalf("callback redirect = %q", loc)
	}
	if cookie.Domain != "playos.dev" {
		t.Fatalf("session cookie domain = %q", cookie.Domain)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", ts.URL+"/auth/logout", nil)
	req.AddCookie(cookie)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var cleared *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			cleared = c
		}
	}
	if cleared == nil || cleared.Domain != "playos.dev" || cleared.MaxAge >= 0 {
		t.Fatalf("cleared cookie = %+v", cleared)
	}
}

func TestInvalidCookieDomainRejected(t *testing.T) {
	for _, bad := range []string{"playos.dev", ".", ".play os.dev", "bad", "..x"} {
		cfg := Config{
			Issuer:       "http://issuer.test",
			ClientID:     "playos-web",
			RedirectURL:  "http://example.test/auth/callback",
			CookieDomain: bad,
		}
		if _, err := New(cfg); err == nil {
			t.Fatalf("CookieDomain %q accepted", bad)
		}
	}
}
