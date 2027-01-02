// SPDX-License-Identifier: AGPL-3.0-only

// Command accountd is the PlayOSUniverse P1 account service.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/accounts"
	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/httpapi"
	"github.com/PlayOS-Foundation/playos-cloud/internal/publisher"
	"github.com/PlayOS-Foundation/playos-cloud/internal/registration"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tenancy"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tickets"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func realmFromIssuer(issuer, fallback string) string {
	u, err := url.Parse(issuer)
	if err == nil {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i := 0; i+1 < len(parts); i++ {
			if parts[i] == "realms" && parts[i+1] != "" {
				return parts[i+1]
			}
		}
	}
	return fallback
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("accountd: DATABASE_URL is required")
	}
	tenantsEnv := os.Getenv("PLAYOS_TENANTS")
	if tenantsEnv == "" {
		log.Fatal("accountd: PLAYOS_TENANTS is required")
	}
	tenants, byIssuer, err := tenancy.ParseTenants(tenantsEnv)
	if err != nil {
		log.Fatalf("accountd: %v", err)
	}
	cfg := &tenancy.Config{
		Tenants:        tenants,
		ByIssuer:       byIssuer,
		AllowedClients: tenancy.ParseAllowedClients(os.Getenv("PLAYOS_ALLOWED_CLIENTS")),
	}
	signer, err := tickets.ParseKeys(os.Getenv("PLAYOS_TICKET_KEYS"), os.Getenv("PLAYOS_TICKET_ACTIVE_KID"))
	if err != nil {
		log.Fatalf("accountd: %v", err)
	}
	store, err := accounts.OpenPostgres(dsn)
	if err != nil {
		log.Fatalf("accountd: database: %v", err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := store.Migrate(ctx); err != nil {
		cancel()
		log.Fatalf("accountd: migrations: %v", err)
	}
	cancel()

	addr := envOr("PLAYOS_HTTP_ADDR", ":8080")
	api := httpapi.NewServer(store, auth.NewValidator(cfg), signer,
		envOr("PLAYOS_TICKET_ISSUER", "https://auth.playos.dev"))
	defaultTenant := envOr("PLAYOS_DEFAULT_TENANT", "playos")
	tenant, ok := tenants[defaultTenant]
	if !ok {
		log.Fatalf("accountd: PLAYOS_DEFAULT_TENANT %q is not in PLAYOS_TENANTS", defaultTenant)
	}
	realm := realmFromIssuer(tenant.Issuer, defaultTenant)
	adminURL := os.Getenv("KEYCLOAK_ADMIN_URL")
	adminClientID := envOr("KEYCLOAK_ADMIN_CLIENT_ID", "playos-accountd")
	adminSecret := os.Getenv("KEYCLOAK_ADMIN_CLIENT_SECRET")
	rateLimit := 20
	if raw := os.Getenv("PLAYOS_REGISTER_RATE_LIMIT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			log.Fatalf("accountd: invalid PLAYOS_REGISTER_RATE_LIMIT %q", raw)
		}
		rateLimit = n
	}
	trustForwarded := false
	if raw := os.Getenv("PLAYOS_TRUST_FORWARDED"); raw != "" {
		trustForwarded = raw == "1" || strings.EqualFold(raw, "true")
	}
	pubStore, perr := publisher.OpenPostgres(dsn)
	if perr != nil {
		log.Fatalf("accountd: publisher store: %v", perr)
	}
	defer pubStore.Close()
	var granter publisher.RoleGranter
	if adminURL != "" && adminSecret != "" {
		reg := registration.NewService(adminURL, adminClientID, adminSecret, realm)
		api.SetRegistrar(reg, rateLimit, trustForwarded)
		granter = reg
		log.Printf("accountd: account creation + publisher role grants enabled for tenant %s (realm %s)", defaultTenant, realm)
	} else {
		log.Printf("accountd: account creation/publisher roles disabled (KEYCLOAK_ADMIN_URL/KEYCLOAK_ADMIN_CLIENT_SECRET unset)")
	}
	api.SetPublisher(pubStore, granter)
	srv := &http.Server{
		Addr:              addr,
		Handler:           api,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("accountd: listening on %s (tenants=%d active_kid=%s)", addr, len(tenants), signer.ActiveKID())
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("accountd: %v", err)
	}
}
