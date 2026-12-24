// Command accountd is the PlayOSUniverse P1 account service.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/accounts"
	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
	"github.com/PlayOS-Foundation/playos-cloud/internal/httpapi"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tenancy"
	"github.com/PlayOS-Foundation/playos-cloud/internal/tickets"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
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
	srv := &http.Server{
		Addr:              addr,
		Handler:           httpapi.NewServer(store, auth.NewValidator(cfg), signer, envOr("PLAYOS_TICKET_ISSUER", "https://playosuniverse.com")),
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
