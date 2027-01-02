// SPDX-License-Identifier: AGPL-3.0-only

package leaderboards

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Store is the persistence interface used by the leaderboards API.
type Store interface {
	Ping(ctx context.Context) error
	UpsertDefinitions(ctx context.Context, tenant, title string, defs []Definition) (int, error)
	ListDefinitions(ctx context.Context, tenant, title string) ([]Definition, error)
	GetDefinition(ctx context.Context, tenant, title, boardID string) (Definition, error)
	SubmitScore(ctx context.Context, d Definition, accountID string, score float64, metadata []byte, now time.Time) (SubmitResult, error)
	Leaderboard(ctx context.Context, d Definition, accountID string, limit int, around bool) (BoardView, error)
}

// PostgresStore implements Store on PostgreSQL.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open PostgreSQL connection.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func (s *PostgresStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close closes the underlying database connection.
func (s *PostgresStore) Close() error { return s.db.Close() }

func (s *PostgresStore) UpsertDefinitions(ctx context.Context, tenant, title string, defs []Definition) (int, error) {
	if len(defs) > MaxBoardsPerTitle {
		return 0, fmt.Errorf("%w: at most %d boards per title", ErrInvalidDefinition, MaxBoardsPerTitle)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	for _, def := range defs {
		def.Tenant = tenant
		def.Title = title
		if err := ValidateDefinition(def); err != nil {
			return 0, err
		}
		var existingScoreType, existingOrder string
		var existingMin, existingMax float64
		err := tx.QueryRowContext(ctx, `
			SELECT score_type, "order", min_value, max_value
			FROM leaderboard_defs WHERE tenant=$1 AND title=$2 AND board_id=$3`,
			tenant, title, def.BoardID).Scan(&existingScoreType, &existingOrder, &existingMin, &existingMax)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO leaderboard_defs
				(tenant, title, board_id, name, description, score_type, "order", min_value, max_value, unit, visibility, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())`,
				tenant, title, def.BoardID, def.Name, def.Description, def.ScoreType, def.Order,
				def.Min, def.Max, def.Unit, def.Visibility); err != nil {
				return 0, err
			}
		case err != nil:
			return 0, err
		default:
			if existingScoreType != def.ScoreType || existingOrder != def.Order ||
				existingMin != def.Min || existingMax != def.Max {
				return 0, fmt.Errorf("%w: board %q changes score_type/order/min/max; use a new board id", ErrDefinitionConflict, def.BoardID)
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE leaderboard_defs
				SET name=$4, description=$5, unit=$6, visibility=$7, updated_at=now()
				WHERE tenant=$1 AND title=$2 AND board_id=$3`,
				tenant, title, def.BoardID, def.Name, def.Description, def.Unit, def.Visibility); err != nil {
				return 0, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(defs), nil
}

func scanDefinition(sc interface{ Scan(...any) error }) (Definition, error) {
	var d Definition
	err := sc.Scan(&d.Tenant, &d.Title, &d.BoardID, &d.Name, &d.Description,
		&d.ScoreType, &d.Order, &d.Min, &d.Max, &d.Unit, &d.Visibility)
	return d, err
}

const defColumns = `tenant, title, board_id, name, description, score_type, "order", min_value, max_value, unit, visibility`

func (s *PostgresStore) ListDefinitions(ctx context.Context, tenant, title string) ([]Definition, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+defColumns+` FROM leaderboard_defs
		WHERE tenant=$1 AND title=$2 ORDER BY board_id`, tenant, title)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Definition, 0)
	for rows.Next() {
		d, err := scanDefinition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDefinition(ctx context.Context, tenant, title, boardID string) (Definition, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+defColumns+` FROM leaderboard_defs
		WHERE tenant=$1 AND title=$2 AND board_id=$3`, tenant, title, boardID)
	d, err := scanDefinition(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Definition{}, ErrDefinitionNotFound
	}
	return d, err
}

func orderClause(d Definition) (string, error) {
	switch d.Order {
	case "higher":
		return "score DESC, achieved_at ASC, account_id ASC", nil
	case "lower":
		return "score ASC, achieved_at ASC, account_id ASC", nil
	default:
		return "", fmt.Errorf("%w: invalid order %q", ErrInvalidDefinition, d.Order)
	}
}

func rankSQL(d Definition) (string, error) {
	order, err := orderClause(d)
	if err != nil {
		return "", err
	}
	return `WITH ranked AS (
		SELECT account_id, score, achieved_at,
		       ROW_NUMBER() OVER (ORDER BY ` + order + `) AS rank
		FROM leaderboard_entries
		WHERE tenant=$1 AND title=$2 AND board_id=$3
	)`, nil
}

func (s *PostgresStore) rankOf(ctx context.Context, d Definition, accountID string) (int, error) {
	cte, err := rankSQL(d)
	if err != nil {
		return 0, err
	}
	var rank int64
	err = s.db.QueryRowContext(ctx, cte+` SELECT rank FROM ranked WHERE account_id=$4`,
		d.Tenant, d.Title, d.BoardID, accountID).Scan(&rank)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return int(rank), err
}

func (s *PostgresStore) SubmitScore(ctx context.Context, d Definition, accountID string, score float64, metadata []byte, now time.Time) (SubmitResult, error) {
	if err := ValidateScore(d, score); err != nil {
		return SubmitResult{}, err
	}
	if len(metadata) == 0 {
		metadata = []byte("{}")
	}
	if len(metadata) > MaxMetadataBytes {
		return SubmitResult{}, fmt.Errorf("%w: metadata exceeds %d bytes", ErrInvalidScore, MaxMetadataBytes)
	}
	if now.IsZero() {
		now = time.Now()
	}
	comparison := "EXCLUDED.score > leaderboard_entries.score"
	if d.Order == "lower" {
		comparison = "EXCLUDED.score < leaderboard_entries.score"
	}
	for {
		var best float64
		var achievedAt time.Time
		err := s.db.QueryRowContext(ctx, `
			INSERT INTO leaderboard_entries
				(tenant, title, board_id, account_id, score, metadata, achieved_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$7)
			ON CONFLICT (tenant, title, board_id, account_id) DO UPDATE
			SET score=EXCLUDED.score,
			    metadata=EXCLUDED.metadata,
			    achieved_at=EXCLUDED.achieved_at,
			    updated_at=EXCLUDED.updated_at
			WHERE `+comparison+`
			RETURNING score, achieved_at`,
			d.Tenant, d.Title, d.BoardID, accountID, score, string(metadata), now).Scan(&best, &achievedAt)
		if err == nil {
			rank, err := s.rankOf(ctx, d, accountID)
			if err != nil {
				return SubmitResult{}, err
			}
			return SubmitResult{Improved: true, PersonalBest: best, Rank: rank, AchievedAt: achievedAt}, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SubmitResult{}, err
		}
		// Not improved: return the existing best.
		err = s.db.QueryRowContext(ctx, `
			SELECT score, achieved_at FROM leaderboard_entries
			WHERE tenant=$1 AND title=$2 AND board_id=$3 AND account_id=$4`,
			d.Tenant, d.Title, d.BoardID, accountID).Scan(&best, &achievedAt)
		if errors.Is(err, sql.ErrNoRows) {
			// Concurrent delete/race: retry the upsert once.
			continue
		}
		if err != nil {
			return SubmitResult{}, err
		}
		rank, err := s.rankOf(ctx, d, accountID)
		if err != nil {
			return SubmitResult{}, err
		}
		return SubmitResult{Improved: false, PersonalBest: best, Rank: rank, AchievedAt: achievedAt}, nil
	}
}

func (s *PostgresStore) Leaderboard(ctx context.Context, d Definition, accountID string, limit int, around bool) (BoardView, error) {
	cte, err := rankSQL(d)
	if err != nil {
		return BoardView{}, err
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `
		SELECT count(*) FROM leaderboard_entries WHERE tenant=$1 AND title=$2 AND board_id=$3`,
		d.Tenant, d.Title, d.BoardID).Scan(&total); err != nil {
		return BoardView{}, err
	}
	view := BoardView{Board: d, Total: total, Entries: make([]Entry, 0)}
	var meRank int64
	var meScore float64
	var meAt time.Time
	err = s.db.QueryRowContext(ctx, cte+` SELECT rank, score, achieved_at FROM ranked WHERE account_id=$4`,
		d.Tenant, d.Title, d.BoardID, accountID).Scan(&meRank, &meScore, &meAt)
	if err == nil {
		view.Me = &Me{Rank: int(meRank), Score: meScore, AchievedAt: meAt}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return BoardView{}, err
	}

	var rows *sql.Rows
	if around && view.Me != nil {
		lo := view.Me.Rank - 5
		if lo < 1 {
			lo = 1
		}
		hi := view.Me.Rank + 5
		rows, err = s.db.QueryContext(ctx, cte+` SELECT rank, account_id, score, achieved_at
			FROM ranked WHERE rank BETWEEN $4 AND $5 ORDER BY rank`, d.Tenant, d.Title, d.BoardID, lo, hi)
	} else {
		rows, err = s.db.QueryContext(ctx, cte+` SELECT rank, account_id, score, achieved_at
			FROM ranked ORDER BY rank LIMIT $4`, d.Tenant, d.Title, d.BoardID, limit)
	}
	if err != nil {
		return BoardView{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var rank int64
		var e Entry
		if err := rows.Scan(&rank, &e.AccountID, &e.Score, &e.AchievedAt); err != nil {
			return BoardView{}, err
		}
		e.Rank = int(rank)
		e.IsMe = e.AccountID == accountID
		view.Entries = append(view.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return BoardView{}, err
	}
	return view, nil
}
