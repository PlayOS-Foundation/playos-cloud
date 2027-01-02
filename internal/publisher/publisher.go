// SPDX-License-Identifier: AGPL-3.0-only

// Package publisher stores PlayOS publisher applications, their admin review
// decisions and the audit trail (Sprint 126).
package publisher

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lib/pq"
)

const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"

	EventSubmitted       = "submitted"
	EventApproved        = "approved"
	EventRejected        = "rejected"
	EventRoleGrantFailed = "role_grant_failed"
)

var (
	ErrNotFound     = errors.New("application not found")
	ErrPending      = errors.New("application already pending")
	ErrInvalidState = errors.New("application state does not allow this decision")
	ErrRoleGrant    = errors.New("publisher role grant failed")
	ErrInvalid      = errors.New("invalid application")
)

// Application is one publisher application row.
type Application struct {
	ID            int64      `json:"id"`
	Tenant        string     `json:"-"`
	KeycloakSub   string     `json:"-"`
	Username      string     `json:"username"`
	Email         string     `json:"email"`
	PublisherName string     `json:"publisher_name"`
	Website       string     `json:"website"`
	Reason        string     `json:"reason"`
	Status        string     `json:"status"`
	RejectReason  string     `json:"reject_reason,omitempty"`
	ReviewedBy    string     `json:"reviewed_by,omitempty"`
	ReviewedAt    *time.Time `json:"reviewed_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// RoleGranter grants a realm role to a Keycloak user.
type RoleGranter interface {
	GrantRealmRole(ctx context.Context, userID, role string) error
}

// Store persists publisher applications.
// ListFilter filters admin publisher-application listings (Sprint 147: offset/query).
type ListFilter struct {
	Tenant string
	Status string
	Query  string
	Limit  int
	Offset int
}

type Store interface {
	Latest(ctx context.Context, tenant, sub string) (*Application, error)
	Create(ctx context.Context, app Application, actorName string, now time.Time) (*Application, error)
	List(ctx context.Context, filter ListFilter) ([]Application, error)
	Get(ctx context.Context, tenant string, id int64) (*Application, error)
	Approve(ctx context.Context, tenant string, id int64, reviewerSub, reviewerName string, now time.Time, grant func(context.Context, string) error) (*Application, error)
	Reject(ctx context.Context, tenant string, id int64, reason, reviewerSub, reviewerName string, now time.Time) (*Application, error)
}

// ValidStatus reports whether status is a valid application status filter.
func ValidStatus(status string) bool {
	return status == StatusPending || status == StatusApproved || status == StatusRejected
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

var websiteURLRe = regexp.MustCompile(`^https://[^\s]+$`)

// ValidateInput normalizes and validates a publisher application submission.
func ValidateInput(name, website, reason string) (string, string, string, error) {
	name = strings.TrimSpace(name)
	website = strings.TrimSpace(website)
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(name); n < 2 || n > 80 || hasControl(name) {
		return "", "", "", fmt.Errorf("%w: publisher_name must be 2-80 printable characters", ErrInvalid)
	}
	if website != "" {
		if len(website) > 200 || hasControl(website) || !websiteURLRe.MatchString(website) {
			return "", "", "", fmt.Errorf("%w: website must be an https:// URL up to 200 characters", ErrInvalid)
		}
	}
	if n := utf8.RuneCountInString(reason); n < 10 || n > 1000 || hasControl(reason) {
		return "", "", "", fmt.Errorf("%w: reason must be 10-1000 printable characters", ErrInvalid)
	}
	return name, website, reason, nil
}

// ValidateRejectReason normalizes an optional rejection reason.
func ValidateRejectReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 || hasControl(reason) {
		return "", fmt.Errorf("%w: reject reason must be at most 500 printable characters", ErrInvalid)
	}
	return reason, nil
}

// OpenPostgres opens the publisher store against the account database.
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

// PostgresStore implements Store with PostgreSQL.
type PostgresStore struct{ db *sql.DB }

func (s *PostgresStore) Close() error { return s.db.Close() }

const appColumns = `id, tenant, keycloak_sub, username, email, publisher_name, website,
	reason, status, reject_reason, reviewed_by, reviewed_at, created_at, updated_at`

type scanner interface{ Scan(dest ...any) error }

func scanApplication(sc scanner) (*Application, error) {
	var a Application
	err := sc.Scan(&a.ID, &a.Tenant, &a.KeycloakSub, &a.Username, &a.Email,
		&a.PublisherName, &a.Website, &a.Reason, &a.Status, &a.RejectReason,
		&a.ReviewedBy, &a.ReviewedAt, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

func insertEvent(ctx context.Context, tx *sql.Tx, appID int64, tenant, actorSub, actorName, action, detail string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO publisher_application_events
		(application_id, tenant, actor_sub, actor_name, action, detail, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, appID, tenant, actorSub, actorName, action, detail, now)
	return err
}

func (s *PostgresStore) Latest(ctx context.Context, tenant, sub string) (*Application, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+appColumns+` FROM publisher_applications
		WHERE tenant=$1 AND keycloak_sub=$2 ORDER BY created_at DESC, id DESC LIMIT 1`, tenant, sub)
	a, err := scanApplication(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PostgresStore) Create(ctx context.Context, app Application, actorName string, now time.Time) (*Application, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRowContext(ctx, `INSERT INTO publisher_applications
		(tenant, keycloak_sub, username, email, publisher_name, website, reason, status, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8,$8)
		RETURNING `+appColumns,
		app.Tenant, app.KeycloakSub, app.Username, app.Email, app.PublisherName, app.Website, app.Reason, now)
	out, err := scanApplication(row)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrPending
		}
		return nil, err
	}
	if err := insertEvent(ctx, tx, out.ID, out.Tenant, app.KeycloakSub, actorName, EventSubmitted, "", now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) List(ctx context.Context, filter ListFilter) ([]Application, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	query := `SELECT ` + appColumns + ` FROM publisher_applications WHERE tenant=$1`
	args := []any{filter.Tenant}
	if filter.Status != "" {
		args = append(args, filter.Status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		n := len(args)
		query += fmt.Sprintf(" AND (LOWER(publisher_name) LIKE $%d OR LOWER(username) LIKE $%d OR LOWER(email) LIKE $%d OR LOWER(website) LIKE $%d)", n, n, n, n)
	}
	args = append(args, limit)
	limitArg := len(args)
	args = append(args, offset)
	query += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d", limitArg, len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Application, 0)
	for rows.Next() {
		a, err := scanApplication(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *PostgresStore) Get(ctx context.Context, tenant string, id int64) (*Application, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+appColumns+` FROM publisher_applications WHERE tenant=$1 AND id=$2`, tenant, id)
	a, err := scanApplication(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *PostgresStore) Approve(ctx context.Context, tenant string, id int64, reviewerSub, reviewerName string, now time.Time, grant func(context.Context, string) error) (*Application, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRowContext(ctx, `SELECT `+appColumns+` FROM publisher_applications
		WHERE tenant=$1 AND id=$2 FOR UPDATE`, tenant, id)
	app, err := scanApplication(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	switch app.Status {
	case StatusApproved:
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return app, nil
	case StatusRejected:
		return nil, ErrInvalidState
	}
	if grant == nil {
		return nil, ErrRoleGrant
	}
	if gerr := grant(ctx, app.KeycloakSub); gerr != nil {
		_ = insertEvent(ctx, tx, app.ID, tenant, reviewerSub, reviewerName, EventRoleGrantFailed, gerr.Error(), now)
		_ = tx.Commit()
		return nil, fmt.Errorf("%w: %v", ErrRoleGrant, gerr)
	}
	upd := tx.QueryRowContext(ctx, `UPDATE publisher_applications
		SET status='approved', reviewed_by=$3, reviewed_at=$4, updated_at=$4
		WHERE tenant=$1 AND id=$2 RETURNING `+appColumns, tenant, id, reviewerSub, now)
	out, err := scanApplication(upd)
	if err != nil {
		return nil, err
	}
	if err := insertEvent(ctx, tx, out.ID, tenant, reviewerSub, reviewerName, EventApproved, "", now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) Reject(ctx context.Context, tenant string, id int64, reason, reviewerSub, reviewerName string, now time.Time) (*Application, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRowContext(ctx, `SELECT `+appColumns+` FROM publisher_applications
		WHERE tenant=$1 AND id=$2 FOR UPDATE`, tenant, id)
	app, err := scanApplication(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	switch app.Status {
	case StatusRejected:
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return app, nil
	case StatusApproved:
		return nil, ErrInvalidState
	}
	upd := tx.QueryRowContext(ctx, `UPDATE publisher_applications
		SET status='rejected', reject_reason=$3, reviewed_by=$4, reviewed_at=$5, updated_at=$5
		WHERE tenant=$1 AND id=$2 RETURNING `+appColumns, tenant, id, reason, reviewerSub, now)
	out, err := scanApplication(upd)
	if err != nil {
		return nil, err
	}
	if err := insertEvent(ctx, tx, out.ID, tenant, reviewerSub, reviewerName, EventRejected, reason, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// MemoryStore is an in-memory Store for tests.
type MemoryStore struct {
	mu     sync.Mutex
	nextID int64
	apps   []Application
	events []MemoryEvent
}

// MemoryEvent is one in-memory audit row.
type MemoryEvent struct {
	ApplicationID int64
	Tenant        string
	ActorSub      string
	ActorName     string
	Action        string
	Detail        string
	CreatedAt     time.Time
}

// NewMemoryStore creates an empty in-memory publisher store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Events returns a copy of recorded audit events.
func (m *MemoryStore) Events() []MemoryEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]MemoryEvent{}, m.events...)
}

func (m *MemoryStore) addEventLocked(appID int64, tenant, actorSub, actorName, action, detail string, now time.Time) {
	m.events = append(m.events, MemoryEvent{ApplicationID: appID, Tenant: tenant, ActorSub: actorSub, ActorName: actorName, Action: action, Detail: detail, CreatedAt: now})
}

func (m *MemoryStore) Latest(_ context.Context, tenant, sub string) (*Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.apps) - 1; i >= 0; i-- {
		if m.apps[i].Tenant == tenant && m.apps[i].KeycloakSub == sub {
			a := m.apps[i]
			return &a, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) Create(_ context.Context, app Application, actorName string, now time.Time) (*Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.apps {
		if m.apps[i].Tenant == app.Tenant && m.apps[i].KeycloakSub == app.KeycloakSub && m.apps[i].Status == StatusPending {
			return nil, ErrPending
		}
	}
	m.nextID++
	now = now.UTC()
	app.ID = m.nextID
	app.Status = StatusPending
	app.CreatedAt = now
	app.UpdatedAt = now
	m.apps = append(m.apps, app)
	m.addEventLocked(app.ID, app.Tenant, app.KeycloakSub, actorName, EventSubmitted, "", now)
	out := app
	return &out, nil
}

func (m *MemoryStore) List(_ context.Context, filter ListFilter) ([]Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := filter.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	needle := strings.ToLower(strings.TrimSpace(filter.Query))
	out := make([]Application, 0, limit)
	skipped := 0
	for i := len(m.apps) - 1; i >= 0 && len(out) < limit; i-- {
		a := m.apps[i]
		if a.Tenant != filter.Tenant {
			continue
		}
		if filter.Status != "" && a.Status != filter.Status {
			continue
		}
		if needle != "" {
			hay := strings.ToLower(a.PublisherName + "\n" + a.Username + "\n" + a.Email + "\n" + a.Website)
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		if skipped < offset {
			skipped++
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (m *MemoryStore) Get(_ context.Context, tenant string, id int64) (*Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.apps {
		if m.apps[i].Tenant == tenant && m.apps[i].ID == id {
			a := m.apps[i]
			return &a, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) Approve(_ context.Context, tenant string, id int64, reviewerSub, reviewerName string, now time.Time, grant func(context.Context, string) error) (*Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	for i := range m.apps {
		a := &m.apps[i]
		if a.Tenant != tenant || a.ID != id {
			continue
		}
		switch a.Status {
		case StatusApproved:
			out := *a
			return &out, nil
		case StatusRejected:
			return nil, ErrInvalidState
		}
		if grant == nil {
			return nil, ErrRoleGrant
		}
		if err := grant(context.Background(), a.KeycloakSub); err != nil {
			m.addEventLocked(a.ID, tenant, reviewerSub, reviewerName, EventRoleGrantFailed, err.Error(), now)
			return nil, fmt.Errorf("%w: %v", ErrRoleGrant, err)
		}
		a.Status = StatusApproved
		a.ReviewedBy = reviewerSub
		t := now
		a.ReviewedAt = &t
		a.UpdatedAt = now
		m.addEventLocked(a.ID, tenant, reviewerSub, reviewerName, EventApproved, "", now)
		out := *a
		return &out, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) Reject(_ context.Context, tenant string, id int64, reason, reviewerSub, reviewerName string, now time.Time) (*Application, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	for i := range m.apps {
		a := &m.apps[i]
		if a.Tenant != tenant || a.ID != id {
			continue
		}
		switch a.Status {
		case StatusRejected:
			out := *a
			return &out, nil
		case StatusApproved:
			return nil, ErrInvalidState
		}
		a.Status = StatusRejected
		a.RejectReason = reason
		a.ReviewedBy = reviewerSub
		t := now
		a.ReviewedAt = &t
		a.UpdatedAt = now
		m.addEventLocked(a.ID, tenant, reviewerSub, reviewerName, EventRejected, reason, now)
		out := *a
		return &out, nil
	}
	return nil, ErrNotFound
}
