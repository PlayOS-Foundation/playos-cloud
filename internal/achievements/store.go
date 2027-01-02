// SPDX-License-Identifier: AGPL-3.0-only

package achievements

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Store is the persistence interface used by the achievements API.
type Store interface {
	Ping(ctx context.Context) error
	UpsertDefinitions(ctx context.Context, tenant, title string, defs []Definition) (int, error)
	ListStates(ctx context.Context, tenant, title, accountID string) ([]State, error)
	GetDefinition(ctx context.Context, tenant, title, achievementID string) (Definition, error)
	Unlock(ctx context.Context, d Definition, accountID string, now time.Time) (UnlockResult, error)
	Progress(ctx context.Context, d Definition, accountID string, value float64, now time.Time) (ProgressResult, error)
}

// PostgresStore implements Store on PostgreSQL.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open PostgreSQL connection.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func (s *PostgresStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *PostgresStore) Close() error                   { return s.db.Close() }

func (s *PostgresStore) UpsertDefinitions(ctx context.Context, tenant, title string, defs []Definition) (int, error) {
	if len(defs) > MaxAchievementsPerTitle {
		return 0, ErrInvalidDefinition
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, d := range defs {
		d.Tenant, d.Title = tenant, title
		if err := ValidateDefinition(d); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO achievement_defs
				(tenant, title, achievement_id, name, description, icon, hidden, points, target, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
			ON CONFLICT (tenant, title, achievement_id) DO UPDATE
			SET name=EXCLUDED.name, description=EXCLUDED.description, icon=EXCLUDED.icon,
			    hidden=EXCLUDED.hidden, points=EXCLUDED.points, target=EXCLUDED.target,
			    updated_at=now()`,
			tenant, title, d.ID, d.Name, d.Description, d.Icon, d.Hidden, d.Points, d.Target); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(defs), nil
}

const defColumns = `tenant, title, achievement_id, name, description, icon, hidden, points, target`

func scanDefinition(sc interface{ Scan(...any) error }) (Definition, error) {
	var d Definition
	err := sc.Scan(&d.Tenant, &d.Title, &d.ID, &d.Name, &d.Description, &d.Icon, &d.Hidden, &d.Points, &d.Target)
	return d, err
}

func (s *PostgresStore) GetDefinition(ctx context.Context, tenant, title, achievementID string) (Definition, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+defColumns+` FROM achievement_defs
		WHERE tenant=$1 AND title=$2 AND achievement_id=$3`, tenant, title, achievementID)
	d, err := scanDefinition(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Definition{}, ErrDefinitionNotFound
	}
	return d, err
}

func (s *PostgresStore) ListStates(ctx context.Context, tenant, title, accountID string) ([]State, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.tenant, d.title, d.achievement_id, d.name, d.description, d.icon, d.hidden, d.points, d.target,
		       COALESCE(p.progress, 0), u.unlocked_at
		FROM achievement_defs d
		LEFT JOIN achievement_progress p
		  ON p.tenant=d.tenant AND p.title=d.title AND p.achievement_id=d.achievement_id AND p.account_id=$3
		LEFT JOIN achievement_unlocks u
		  ON u.tenant=d.tenant AND u.title=d.title AND u.achievement_id=d.achievement_id AND u.account_id=$3
		WHERE d.tenant=$1 AND d.title=$2
		ORDER BY d.achievement_id`, tenant, title, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]State, 0)
	for rows.Next() {
		var st State
		var unlockedAt sql.NullTime
		if err := rows.Scan(&st.Definition.Tenant, &st.Definition.Title, &st.Definition.ID,
			&st.Definition.Name, &st.Definition.Description, &st.Definition.Icon,
			&st.Definition.Hidden, &st.Definition.Points, &st.Definition.Target,
			&st.Progress, &unlockedAt); err != nil {
			return nil, err
		}
		if unlockedAt.Valid {
			st.Unlocked = true
			t := unlockedAt.Time
			st.UnlockedAt = &t
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *PostgresStore) Unlock(ctx context.Context, d Definition, accountID string, now time.Time) (UnlockResult, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return UnlockResult{}, err
	}
	defer tx.Rollback()
	var unlockedAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO achievement_unlocks (tenant, title, achievement_id, account_id, unlocked_at)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant, title, achievement_id, account_id) DO NOTHING
		RETURNING unlocked_at`, d.Tenant, d.Title, d.ID, accountID, now).Scan(&unlockedAt)
	first := err == nil
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.QueryRowContext(ctx, `
			SELECT unlocked_at FROM achievement_unlocks
			WHERE tenant=$1 AND title=$2 AND achievement_id=$3 AND account_id=$4`,
			d.Tenant, d.Title, d.ID, accountID).Scan(&unlockedAt); err != nil {
			return UnlockResult{}, err
		}
	} else if err != nil {
		return UnlockResult{}, err
	}
	var total int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(d.points), 0)
		FROM achievement_unlocks u
		JOIN achievement_defs d
		  ON d.tenant=u.tenant AND d.title=u.title AND d.achievement_id=u.achievement_id
		WHERE u.tenant=$1 AND u.title=$2 AND u.account_id=$3`,
		d.Tenant, d.Title, accountID).Scan(&total); err != nil {
		return UnlockResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return UnlockResult{}, err
	}
	return UnlockResult{Unlocked: true, FirstTime: first, UnlockedAt: unlockedAt, Points: d.Points, TotalPoints: total}, nil
}

func (s *PostgresStore) Progress(ctx context.Context, d Definition, accountID string, value float64, now time.Time) (ProgressResult, error) {
	if err := ValidateProgress(d, value); err != nil {
		return ProgressResult{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	var progress float64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO achievement_progress (tenant, title, achievement_id, account_id, progress, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant, title, achievement_id, account_id) DO UPDATE
		SET progress=GREATEST(achievement_progress.progress, EXCLUDED.progress), updated_at=EXCLUDED.updated_at
		RETURNING progress`, d.Tenant, d.Title, d.ID, accountID, value, now).Scan(&progress)
	if err != nil {
		return ProgressResult{}, err
	}
	var unlocked bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM achievement_unlocks
		  WHERE tenant=$1 AND title=$2 AND achievement_id=$3 AND account_id=$4)`,
		d.Tenant, d.Title, d.ID, accountID).Scan(&unlocked); err != nil {
		return ProgressResult{}, err
	}
	return ProgressResult{Progress: progress, Target: d.Target, Unlocked: unlocked}, nil
}
