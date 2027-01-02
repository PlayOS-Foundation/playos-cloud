// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// S143: the Keycloak PlayOS login theme must stay aligned with the canonical
// web design tokens (playos-foundation/site/assets/tokens.css) on the shared
// palette, radii and WOFF2 font faces. Theme-only accents (--playos-blue,
// --playos-violet, --playos-danger) are allowed.
func TestKeycloakThemeTokensAlignWithPlayOSDesign(t *testing.T) {
	cssPath := filepath.Join("..", "..", "identity", "keycloak", "themes", "playos", "login", "resources", "css", "playos.css")
	data, err := os.ReadFile(cssPath)
	if err != nil {
		t.Fatalf("read theme css: %v", err)
	}
	css := stripCSSComments(string(data))

	for _, want := range []string{
		"--playos-bg-deep: #06142e;",
		"--playos-bg-mid: #0a1d3d;",
		"--playos-text: #edf3fb;",
		"--playos-text-dim: #aebdd1;",
		"--playos-text-muted: #8296b1;",
		"--playos-cyan: #5cc8ff;",
		"--playos-cyan-strong: #38b6ff;",
		"--playos-radius: 16px;",
		"--playos-card-radius: 22px;",
		`font-family: "Space Grotesk";`,
		`font-family: "IBM Plex Sans";`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("keycloak theme missing %q", want)
		}
	}
	for _, bad := range []string{
		"--playos-bg-mid: #0b2550",
		"--playos-radius: 14px",
		"--playos-card-radius: 24px",
		".ttf",
		"format(\"truetype\")",
	} {
		if strings.Contains(css, bad) {
			t.Errorf("keycloak theme still contains %q", bad)
		}
	}

	re := regexp.MustCompile(`url\("\.\./fonts/([^"]+)"\)`)
	matches := re.FindAllStringSubmatch(css, -1)
	if len(matches) < 5 {
		t.Fatalf("expected at least 5 theme font references, got %d", len(matches))
	}
	fontsDir := filepath.Join(filepath.Dir(cssPath), "..", "fonts")
	for _, m := range matches {
		if !strings.HasSuffix(m[1], ".woff2") {
			t.Errorf("theme font reference is not WOFF2: %s", m[1])
		}
		if st, err := os.Stat(filepath.Join(fontsDir, m[1])); err != nil || st.IsDir() {
			t.Errorf("theme font file missing: %s", m[1])
		}
	}
}

func stripCSSComments(s string) string {
	return regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(s, "")
}

// S143: the BFF serves the Foundation site directory; WOFF2 fonts and tokens.css
// must come back with the right MIME types (so @font-face and stylesheet loading
// work under playos.dev / auth.playos.dev).
func TestSiteStaticServesWOFF2AndTokensCSS(t *testing.T) {
	_, _, ts := newTestServerWith(t, func(cfg *Config) {
		fontsDir := filepath.Join(cfg.SiteDir, "assets", "fonts")
		if err := os.MkdirAll(fontsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fontsDir, "Test.woff2"), []byte("wOF2"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfg.SiteDir, "assets", "tokens.css"), []byte(":root{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	client := ts.Client()

	resp, err := client.Get(ts.URL + "/assets/fonts/Test.woff2")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("woff2 status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "font/woff2" {
		t.Fatalf("woff2 content-type = %q want font/woff2", got)
	}

	resp, err = client.Get(ts.URL + "/assets/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tokens.css status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Fatalf("tokens.css content-type = %q", got)
	}
}

// S143: the /activate page (inline template) loads tokens.css and the bumped
// style.css asset version from the Foundation site directory.
func TestActivatePageLoadsTokensAndBumpedStyleAsset(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, err := ts.Client().Get(ts.URL + "/activate")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/activate status = %d", resp.StatusCode)
	}
	body := make([]byte, 0, 8192)
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		body = append(body, buf[:n]...)
		if rerr != nil {
			break
		}
	}
	html := string(body)
	for _, want := range []string{
		`href="/assets/tokens.css?v=1"`,
		`href="/assets/style.css?v=8"`,
		`href="/assets/auth.css?v=3"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("/activate page missing %q", want)
		}
	}
	for _, stale := range []string{"style.css?v=4", "style.css?v=5", "style.css?v=7"} {
		if strings.Contains(html, stale) {
			t.Fatalf("/activate page still references %s", stale)
		}
	}
}
