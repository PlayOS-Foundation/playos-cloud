// SPDX-License-Identifier: AGPL-3.0-only

// Command achievementd is the PlayOSUniverse P5 achievements service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	achmigrations "github.com/PlayOS-Foundation/playos-cloud/internal/achievements/migrations"
	"github.com/PlayOS-Foundation/playos-cloud/internal/achievements"
	"github.com/PlayOS-Foundation/playos-cloud/internal/cloudsvc"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "import-def" {
		if err := runImport(os.Args[2:]); err != nil {
			log.Fatalf("achievementd import-def: %v", err)
		}
		return
	}
	if err := runServer(); err != nil {
		log.Fatalf("achievementd: %v", err)
	}
}

func loadConfig() (cloudsvc.Config, error) {
	cfg, err := cloudsvc.LoadConfig()
	if err != nil {
		return cloudsvc.Config{}, err
	}
	if cfg.ServiceName != "achievements" {
		return cloudsvc.Config{}, fmt.Errorf("PLAYOS_SERVICE_NAME must be \"achievements\" (got %q)", cfg.ServiceName)
	}
	return cfg, nil
}

func openStore(ctx context.Context, cfg cloudsvc.Config) (*achievements.PostgresStore, error) {
	db, err := cloudsvc.OpenDB(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if err := cloudsvc.RunMigrations(ctx, db, achmigrations.Files); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrations: %w", err)
	}
	return achievements.NewPostgresStore(db), nil
}

func runImport(args []string) error {
	fs := flag.NewFlagSet("import-def", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant name (must be in PLAYOS_TENANTS)")
	title := fs.String("title", "", "game id (manifest id)")
	manifestPath := fs.String("manifest", "", "path to manifest.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenant == "" || *title == "" || *manifestPath == "" {
		return fmt.Errorf("usage: achievementd import-def --tenant <tenant> --title <game-id> --manifest <manifest.json>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Tenants[*tenant] == "" {
		return fmt.Errorf("tenant %q is not in PLAYOS_TENANTS", *tenant)
	}
	data, err := os.ReadFile(*manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	defs, err := achievements.ParseManifest(*title, data)
	if err != nil {
		return err
	}
	if len(defs) == 0 {
		return fmt.Errorf("manifest has no achievements")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()
	count, err := store.UpsertDefinitions(ctx, *tenant, *title, defs)
	if err != nil {
		return err
	}
	fmt.Printf("imported %d achievement definition(s) for tenant=%s title=%s\n", count, *tenant, *title)
	for _, d := range defs {
		fmt.Printf("  %s (%d pts, target %g, hidden=%v)\n", d.ID, d.Points, d.Target, d.Hidden)
	}
	return nil
}

func runServer() error {
	cfg, err := loadConfig()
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
	limiter := cloudsvc.NewRateLimiter(cfg.RateLimitPerMinute, cfg.TrustForwarded)
	api := achievements.NewServer(store, verifier, limiter)
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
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
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("achievementd: listening on %s (service=%s tenants=%d)", cfg.HTTPAddr, cfg.ServiceName, len(cfg.Tenants))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
