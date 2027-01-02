// SPDX-License-Identifier: AGPL-3.0-only

// Command web is the PlayOSUniverse website BFF: OIDC authorization code +
// PKCE for the public playos-web client, in-memory sessions, the
// device-link /activate route and static hosting for the Foundation site.
package main

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/web"
)

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func envInt64Or(key string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		log.Fatalf("web: invalid %s %q", key, raw)
	}
	return n
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	issuer := strings.TrimRight(os.Getenv("PLAYOS_WEB_ISSUER"), "/")
	if issuer == "" {
		log.Fatal("web: PLAYOS_WEB_ISSUER is required")
	}
	redirect := os.Getenv("PLAYOS_WEB_REDIRECT_URL")
	if redirect == "" {
		if origin := strings.TrimRight(os.Getenv("PLAYOS_WEB_ORIGIN"), "/"); origin != "" {
			redirect = origin + "/auth/callback"
		}
	}
	if redirect == "" {
		log.Fatal("web: PLAYOS_WEB_REDIRECT_URL (or PLAYOS_WEB_ORIGIN) is required")
	}
	siteDir := envOr("PLAYOS_WEB_SITE_DIR", "/srv/site")

	ttl := 8 * time.Hour
	if raw := os.Getenv("PLAYOS_WEB_SESSION_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			log.Fatalf("web: invalid PLAYOS_WEB_SESSION_TTL %q", raw)
		}
		ttl = d
	}
	secure := strings.HasPrefix(strings.ToLower(redirect), "https://")
	if raw := os.Getenv("PLAYOS_WEB_COOKIE_SECURE"); raw != "" {
		secure = raw == "1" || strings.EqualFold(raw, "true")
	}

	var key []byte
	if raw := os.Getenv("PLAYOS_WEB_SESSION_KEY"); raw != "" {
		key = []byte(raw)
	} else {
		log.Print("web: PLAYOS_WEB_SESSION_KEY is unset; using an ephemeral key (sessions reset on restart)")
	}

	srv, err := web.New(web.Config{
		Issuer:             issuer,
		ClientID:           envOr("PLAYOS_WEB_CLIENT_ID", "playos-web"),
		RedirectURL:        redirect,
		AuthURL:            os.Getenv("PLAYOS_WEB_AUTH_URL"),
		TokenURL:           os.Getenv("PLAYOS_WEB_TOKEN_URL"),
		JWKSURL:            os.Getenv("PLAYOS_WEB_JWKS_URL"),
		LogoutURL:          os.Getenv("PLAYOS_WEB_LOGOUT_URL"),
		DeviceVerifyURL:    os.Getenv("PLAYOS_WEB_DEVICE_VERIFY_URL"),
		SiteDir:            siteDir,
		SessionKey:         key,
		SessionTTL:         ttl,
		SecureCookies:      secure,
		AllowedNextOrigins: splitCSV(os.Getenv("PLAYOS_WEB_ALLOWED_NEXT_ORIGINS")),
		CORSOrigins:        splitCSV(os.Getenv("PLAYOS_WEB_CORS_ORIGINS")),
		CookieDomain:       os.Getenv("PLAYOS_WEB_COOKIE_DOMAIN"),
		AccountdURL:        strings.TrimRight(os.Getenv("PLAYOS_WEB_ACCOUNTD_URL"), "/"),
		MarketplaceURL:     envOr("PLAYOS_WEB_MARKETPLACE_URL", ""),
		MaxUploadBytes:     envInt64Or("PLAYOS_WEB_MAX_UPLOAD_BYTES", 1<<30),
	})
	if err != nil {
		log.Fatalf("web: %v", err)
	}
	addr := envOr("PLAYOS_WEB_ADDR", ":8080")
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		_ = httpSrv.Close()
	}()
	log.Printf("playos-web: listening on %s (issuer %s, redirect %s, site %s)", addr, issuer, redirect, siteDir)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("web: %v", err)
	}
}
