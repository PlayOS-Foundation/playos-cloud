// SPDX-License-Identifier: AGPL-3.0-only

package accounts

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"sync"

	_ "github.com/lib/pq"

	"github.com/PlayOS-Foundation/playos-cloud/migrations"
)

type Account struct {
	AccountID   string
	DisplayName string
	Tenant      string
}

type Store interface {
	Upsert(ctx context.Context, tenant, accountID, displayName string) (Account, error)
}

type PostgresStore struct {
	db *sql.DB
}

func OpenPostgres(dsn string) (*PostgresStore, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &PostgresStore{db: db}, nil
}

func (s *PostgresStore) Close() error { return s.db.Close() }

// Migrate applies embedded SQL migrations under an advisory lock.
func (s *PostgresStore) Migrate(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(hashtext('playos_cloud_migrations'))"); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock(hashtext('playos_cloud_migrations'))")

	entries, err := migrations.Files.ReadDir(".")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, string(body)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	return nil
}

func (s *PostgresStore) Upsert(ctx context.Context, tenant, accountID, displayName string) (Account, error) {
	var out Account
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO accounts (tenant, account_id, display_name)
		VALUES ($1, $2, $3)
		ON CONFLICT (tenant, account_id)
		DO UPDATE SET display_name = EXCLUDED.display_name, updated_at = now()
		RETURNING tenant, account_id, display_name
	`, tenant, accountID, displayName).Scan(&out.Tenant, &out.AccountID, &out.DisplayName)
	return out, err
}

// MemoryStore is used by unit tests.
type MemoryStore struct {
	mu       sync.Mutex
	accounts map[string]Account
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{accounts: make(map[string]Account)}
}

func (m *MemoryStore) Upsert(_ context.Context, tenant, accountID, displayName string) (Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenant + "|" + accountID
	a := Account{Tenant: tenant, AccountID: accountID, DisplayName: displayName}
	m.accounts[key] = a
	return a, nil
}
