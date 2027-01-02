// SPDX-License-Identifier: AGPL-3.0-only

// Command savesd is the PlayOSUniverse P3 cloud saves service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
	"github.com/PlayOS-Foundation/playos-cloud/internal/saves"
	savesmigrations "github.com/PlayOS-Foundation/playos-cloud/internal/saves/migrations"
)

func main() {
	if err := runServer(); err != nil {
		log.Fatalf("savesd: %v", err)
	}
}

func loadConfig() (cloudsvc.Config, saves.Limits, int, error) {
	cfg, err := cloudsvc.LoadConfig()
	if err != nil {
		return cloudsvc.Config{}, saves.Limits{}, 0, err
	}
	if cfg.ServiceName != saves.ServiceName {
		return cloudsvc.Config{}, saves.Limits{}, 0,
			fmt.Errorf("PLAYOS_SERVICE_NAME must be %q (got %q)", saves.ServiceName, cfg.ServiceName)
	}
	limits, err := saves.ParseLimits(os.Getenv)
	if err != nil {
		return cloudsvc.Config{}, saves.Limits{}, 0, err
	}
	rate := cfg.RateLimitPerMinute
	if raw := strings.TrimSpace(os.Getenv("PLAYOS_SAVES_RATE_LIMIT_PER_MINUTE")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return cloudsvc.Config{}, saves.Limits{}, 0,
				fmt.Errorf("invalid PLAYOS_SAVES_RATE_LIMIT_PER_MINUTE %q", raw)
		}
		rate = n
	}
	return cfg, limits, rate, nil
}

func openStore(ctx context.Context, cfg cloudsvc.Config) (*saves.PostgresStore, error) {
	db, err := cloudsvc.OpenDB(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if err := cloudsvc.RunMigrations(ctx, db, savesmigrations.Files); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrations: %w", err)
	}
	return saves.NewPostgresStore(db), nil
}

func runServer() error {
	cfg, limits, rate, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	store, err := openStore(ctx, cfg)
	cancel()
	if err != nil {
		return err
	}
	defer store.Close()
	verifier, err := cloudsvc.NewVerifier(context.Background(), cfg)
	if err != nil {
		return err
	}
	limiter := cloudsvc.NewRateLimiter(rate, cfg.TrustForwarded)
	api := saves.NewServer(store, verifier, limiter, limits)
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           api,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("savesd: listening on %s (service=%s tenants=%d max_bytes=%d max_slots=%d max_total=%d)",
		cfg.HTTPAddr, cfg.ServiceName, len(cfg.Tenants), limits.MaxBytes, limits.MaxSlots, limits.MaxTotalBytes)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
