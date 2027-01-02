// SPDX-License-Identifier: AGPL-3.0-only

package saves

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Store is the persistence interface used by the saves API.
type Store interface {
	Ping(ctx context.Context) error
	List(ctx context.Context, tenant, title, accountID string) ([]Meta, int64, error)
	Get(ctx context.Context, tenant, title, accountID, slot string) (Meta, []byte, error)
	Put(ctx context.Context, tenant, title, accountID, slot string, baseVersion int, sha string, payload []byte, limits Limits, now time.Time) (Meta, error)
	Delete(ctx context.Context, tenant, title, accountID, slot string, baseVersion int) error
}

// PostgresStore implements Store on PostgreSQL.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open PostgreSQL connection.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func (s *PostgresStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *PostgresStore) Close() error                   { return s.db.Close() }

// List returns slot metadata and total bytes for (tenant, title, account).
func (s *PostgresStore) List(ctx context.Context, tenant, title, accountID string) ([]Meta, int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT slot, version, sha256, size, updated_at
		FROM save_slots
		WHERE tenant=$1 AND title=$2 AND account_id=$3
		ORDER BY slot`, tenant, title, accountID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]Meta, 0)
	var total int64
	for rows.Next() {
		var m Meta
		var updated time.Time
		if err := rows.Scan(&m.Slot, &m.Version, &m.SHA256, &m.Size, &updated); err != nil {
			return nil, 0, err
		}
		m.UpdatedAt = updated.Unix()
		total += m.Size
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// Get returns slot metadata and payload, or ErrNotFound.
func (s *PostgresStore) Get(ctx context.Context, tenant, title, accountID, slot string) (Meta, []byte, error) {
	var m Meta
	var payload []byte
	var updated time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT slot, version, sha256, size, payload, updated_at
		FROM save_slots
		WHERE tenant=$1 AND title=$2 AND account_id=$3 AND slot=$4`,
		tenant, title, accountID, slot).Scan(&m.Slot, &m.Version, &m.SHA256, &m.Size, &payload, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Meta{}, nil, ErrNotFound
	}
	if err != nil {
		return Meta{}, nil, err
	}
	m.UpdatedAt = updated.Unix()
	return m, payload, nil
}

func scanCurrent(ctx context.Context, tx *sql.Tx, tenant, title, accountID, slot string, forUpdate bool) (*Meta, error) {
	q := `SELECT slot, version, sha256, size, updated_at
		FROM save_slots
		WHERE tenant=$1 AND title=$2 AND account_id=$3 AND slot=$4`
	if forUpdate {
		q += " FOR UPDATE"
	}
	var m Meta
	var updated time.Time
	err := tx.QueryRowContext(ctx, q, tenant, title, accountID, slot).Scan(
		&m.Slot, &m.Version, &m.SHA256, &m.Size, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.UpdatedAt = updated.Unix()
	return &m, nil
}

// Put creates or updates a slot with base-version and quota checks in one transaction.
func (s *PostgresStore) Put(ctx context.Context, tenant, title, accountID, slot string,
	baseVersion int, sha string, payload []byte, limits Limits, now time.Time) (Meta, error) {
	if int64(len(payload)) > limits.MaxBytes {
		return Meta{}, ErrTooLarge
	}
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Meta{}, err
	}
	defer tx.Rollback()

	cur, err := scanCurrent(ctx, tx, tenant, title, accountID, slot, true)
	if err != nil {
		return Meta{}, err
	}
	if cur == nil {
		if baseVersion != 0 {
			return Meta{}, &ConflictError{Current: nil}
		}
		var count int
		var total int64
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(SUM(size),0) FROM save_slots
			WHERE tenant=$1 AND title=$2 AND account_id=$3`,
			tenant, title, accountID).Scan(&count, &total); err != nil {
			return Meta{}, err
		}
		if count >= limits.MaxSlots || total+int64(len(payload)) > limits.MaxTotalBytes {
			return Meta{}, ErrQuota
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO save_slots
				(tenant, title, account_id, slot, version, sha256, size, payload, updated_at)
			VALUES ($1,$2,$3,$4,1,$5,$6,$7,$8)`,
			tenant, title, accountID, slot, sha, len(payload), payload, now); err != nil {
			return Meta{}, err
		}
		if err := tx.Commit(); err != nil {
			return Meta{}, err
		}
		return metaFromRow(slot, 1, sha, int64(len(payload)), now), nil
	}
	if baseVersion != cur.Version {
		return Meta{}, &ConflictError{Current: cur}
	}
	var total int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(size),0) FROM save_slots
		WHERE tenant=$1 AND title=$2 AND account_id=$3`,
		tenant, title, accountID).Scan(&total); err != nil {
		return Meta{}, err
	}
	newTotal := total - cur.Size + int64(len(payload))
	if newTotal > limits.MaxTotalBytes {
		return Meta{}, ErrQuota
	}
	next := cur.Version + 1
	if _, err := tx.ExecContext(ctx, `
		UPDATE save_slots
		SET version=$5, sha256=$6, size=$7, payload=$8, updated_at=$9
		WHERE tenant=$1 AND title=$2 AND account_id=$3 AND slot=$4`,
		tenant, title, accountID, slot, next, sha, len(payload), payload, now); err != nil {
		return Meta{}, err
	}
	if err := tx.Commit(); err != nil {
		return Meta{}, err
	}
	return metaFromRow(slot, next, sha, int64(len(payload)), now), nil
}

// Delete removes a slot when baseVersion matches; absent slots are a no-op.
func (s *PostgresStore) Delete(ctx context.Context, tenant, title, accountID, slot string, baseVersion int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, err := scanCurrent(ctx, tx, tenant, title, accountID, slot, true)
	if err != nil {
		return err
	}
	if cur == nil {
		return tx.Commit()
	}
	if baseVersion != cur.Version {
		return &ConflictError{Current: cur}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM save_slots
		WHERE tenant=$1 AND title=$2 AND account_id=$3 AND slot=$4`,
		tenant, title, accountID, slot); err != nil {
		return err
	}
	return tx.Commit()
}
