// SPDX-License-Identifier: AGPL-3.0-only

package leaderboards

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	MaxBoardsPerTitle = 32
	MaxMetadataBytes  = 1024
	MaxNameLen        = 128
	MaxDescriptionLen = 512
	MaxUnitLen        = 16
)

var (
	ErrDefinitionNotFound = errors.New("leaderboard definition not found")
	ErrDefinitionConflict = errors.New("leaderboard definition conflicts with an existing definition")
	ErrInvalidDefinition  = errors.New("invalid leaderboard definition")
	ErrInvalidScore       = errors.New("invalid score")
)

// Definition is a leaderboard declared in a signed game manifest.
type Definition struct {
	Tenant      string
	Title       string
	BoardID     string
	Name        string
	Description string
	ScoreType   string
	Order       string
	Min         float64
	Max         float64
	Unit        string
	Visibility  string
}

// SubmitResult is the outcome of a best-score submission.
type SubmitResult struct {
	Improved     bool      `json:"improved"`
	PersonalBest float64   `json:"personal_best"`
	Rank         int       `json:"rank"`
	AchievedAt   time.Time `json:"achieved_at"`
}

// Entry is one ranked leaderboard row.
type Entry struct {
	Rank        int       `json:"rank"`
	AccountID   string    `json:"account_id"`
	DisplayName *string   `json:"display_name"`
	Score       float64   `json:"score"`
	AchievedAt  time.Time `json:"achieved_at"`
	IsMe        bool      `json:"is_me"`
}

// Me is the caller's personal leaderboard position.
type Me struct {
	Rank       int       `json:"rank"`
	Score      float64   `json:"score"`
	AchievedAt time.Time `json:"achieved_at"`
}

// BoardView is the read result for one board.
type BoardView struct {
	Board   Definition
	Entries []Entry
	Me      *Me
	Total   int
}

type manifestBoard struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	ScoreType   string   `json:"score_type"`
	Order       string   `json:"order"`
	Min         *float64 `json:"min"`
	Max         *float64 `json:"max"`
	Unit        string   `json:"unit"`
	Visibility  string   `json:"visibility"`
}

type manifestDoc struct {
	ID           string          `json:"id"`
	Leaderboards []manifestBoard `json:"leaderboards"`
}

// ParseManifest extracts and validates leaderboard definitions from a game
// manifest.json. The title argument is the game id from the ticket/CLI.
func ParseManifest(title string, data []byte) ([]Definition, error) {
	if !validSlug(title) {
		return nil, fmt.Errorf("%w: invalid title %q", ErrInvalidDefinition, title)
	}
	var doc manifestDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid manifest JSON", ErrInvalidDefinition)
	}
	if doc.ID != "" && doc.ID != title {
		return nil, fmt.Errorf("%w: manifest id %q does not match title %q", ErrInvalidDefinition, doc.ID, title)
	}
	if len(doc.Leaderboards) > MaxBoardsPerTitle {
		return nil, fmt.Errorf("%w: at most %d leaderboards per title", ErrInvalidDefinition, MaxBoardsPerTitle)
	}
	seen := make(map[string]bool, len(doc.Leaderboards))
	out := make([]Definition, 0, len(doc.Leaderboards))
	for i, b := range doc.Leaderboards {
		if b.Min == nil || b.Max == nil {
			return nil, fmt.Errorf("%w: leaderboard[%d] requires min and max", ErrInvalidDefinition, i)
		}
		vis := b.Visibility
		if vis == "" {
			vis = "public"
		}
		d := Definition{
			Title: title, BoardID: b.ID, Name: b.Name, Description: b.Description,
			ScoreType: b.ScoreType, Order: b.Order, Min: *b.Min, Max: *b.Max,
			Unit: b.Unit, Visibility: vis,
		}
		if err := ValidateDefinition(d); err != nil {
			return nil, err
		}
		if seen[d.BoardID] {
			return nil, fmt.Errorf("%w: duplicate board id %q", ErrInvalidDefinition, d.BoardID)
		}
		seen[d.BoardID] = true
		out = append(out, d)
	}
	return out, nil
}

// ValidateDefinition validates all fields of a leaderboard definition.
func ValidateDefinition(d Definition) error {
	if !validSlug(d.Title) {
		return fmt.Errorf("%w: invalid title", ErrInvalidDefinition)
	}
	if !validSlug(d.BoardID) {
		return fmt.Errorf("%w: invalid board id %q", ErrInvalidDefinition, d.BoardID)
	}
	name := strings.TrimSpace(d.Name)
	if name == "" || len(name) > MaxNameLen {
		return fmt.Errorf("%w: invalid board name", ErrInvalidDefinition)
	}
	if len(d.Description) > MaxDescriptionLen || len(d.Unit) > MaxUnitLen {
		return fmt.Errorf("%w: description or unit too long", ErrInvalidDefinition)
	}
	switch d.ScoreType {
	case "integer", "decimal", "duration_ms":
	default:
		return fmt.Errorf("%w: unsupported score_type %q", ErrInvalidDefinition, d.ScoreType)
	}
	switch d.Order {
	case "higher", "lower":
	default:
		return fmt.Errorf("%w: unsupported order %q", ErrInvalidDefinition, d.Order)
	}
	if math.IsNaN(d.Min) || math.IsInf(d.Min, 0) || math.IsNaN(d.Max) || math.IsInf(d.Max, 0) {
		return fmt.Errorf("%w: min/max must be finite", ErrInvalidDefinition)
	}
	if d.Min > d.Max {
		return fmt.Errorf("%w: min must be <= max", ErrInvalidDefinition)
	}
	if d.ScoreType == "integer" || d.ScoreType == "duration_ms" {
		if math.Trunc(d.Min) != d.Min || math.Trunc(d.Max) != d.Max {
			return fmt.Errorf("%w: min/max must be integers for %s", ErrInvalidDefinition, d.ScoreType)
		}
	}
	if d.ScoreType == "duration_ms" && d.Min < 0 {
		return fmt.Errorf("%w: duration_ms min must be >= 0", ErrInvalidDefinition)
	}
	switch d.Visibility {
	case "public", "private":
	default:
		return fmt.Errorf("%w: unsupported visibility %q", ErrInvalidDefinition, d.Visibility)
	}
	return nil
}

// ValidateScore checks a submitted score against the board definition.
func ValidateScore(d Definition, score float64) error {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return fmt.Errorf("%w: score must be finite", ErrInvalidScore)
	}
	if score < d.Min || score > d.Max {
		return fmt.Errorf("%w: score is outside [%g, %g]", ErrInvalidScore, d.Min, d.Max)
	}
	if d.ScoreType == "integer" || d.ScoreType == "duration_ms" {
		if math.Trunc(score) != score {
			return fmt.Errorf("%w: score must be an integer for %s", ErrInvalidScore, d.ScoreType)
		}
	}
	return nil
}

func validSlug(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}
