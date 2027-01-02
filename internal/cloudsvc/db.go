// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

// OpenDB opens a PostgreSQL connection and verifies it is reachable.
func OpenDB(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// MigrationNames returns the sorted .sql migration filenames in fsys.
func MigrationNames(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

// RunMigrations applies every .sql migration in fsys in lexical order under a
// PostgreSQL advisory lock. Migrations must be idempotent.
func RunMigrations(ctx context.Context, db *sql.DB, fsys fs.FS) error {
	names, err := MigrationNames(fsys)
	if err != nil {
		return err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtext('playos_cloud_migrations:' || current_database()))`); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtext('playos_cloud_migrations:' || current_database()))`)

	for _, name := range names {
		body, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, string(body)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	return nil
}

// HealthHandler responds to GET /healthz with a DB ping when db is non-nil.
func HealthHandler(db *sql.DB, service string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := db.PingContext(ctx); err != nil {
				WriteError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable")
				return
			}
		}
		WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "service": service})
	}
}
