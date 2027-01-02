// SPDX-License-Identifier: AGPL-3.0-only

package achievements

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	MaxAchievementsPerTitle = 128
	MaxNameLen              = 128
	MaxDescriptionLen       = 512
	MaxIconLen              = 256
)

var (
	ErrDefinitionNotFound = errors.New("achievement definition not found")
	ErrInvalidDefinition  = errors.New("invalid achievement definition")
	ErrInvalidProgress    = errors.New("invalid progress value")
)

// Definition is an achievement declared in a signed game manifest.
type Definition struct {
	Tenant      string
	Title       string
	ID          string
	Name        string
	Description string
	Icon        string
	Hidden      bool
	Points      int
	Target      float64
}

// State is a definition plus one account's progress/unlock state.
type State struct {
	Definition Definition
	Progress   float64
	Unlocked   bool
	UnlockedAt *time.Time
}

// UnlockResult is returned by an unlock request.
type UnlockResult struct {
	Unlocked    bool      `json:"unlocked"`
	FirstTime   bool      `json:"first_time"`
	UnlockedAt  time.Time `json:"unlocked_at"`
	Points      int       `json:"points"`
	TotalPoints int       `json:"total_points"`
}

// ProgressResult is returned by a progress request.
type ProgressResult struct {
	Progress float64 `json:"progress"`
	Target   float64 `json:"target"`
	Unlocked bool    `json:"unlocked"`
}

type manifestAchievement struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Icon        string   `json:"icon"`
	Hidden      bool     `json:"hidden"`
	Points      *int     `json:"points"`
	Target      *float64 `json:"target"`
}

type manifestDoc struct {
	ID           string                `json:"id"`
	Achievements []manifestAchievement `json:"achievements"`
}

// ParseManifest extracts and validates achievement definitions from manifest.json.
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
	if len(doc.Achievements) > MaxAchievementsPerTitle {
		return nil, fmt.Errorf("%w: at most %d achievements per title", ErrInvalidDefinition, MaxAchievementsPerTitle)
	}
	seen := make(map[string]bool, len(doc.Achievements))
	out := make([]Definition, 0, len(doc.Achievements))
	for _, a := range doc.Achievements {
		// The manifest contract requires points and target, but older published
		// manifests (e.g. cloud-demo 1.0.1) omit them. An omitted points defaults
		// to 0 and an omitted target to 1 (unlock-once); explicit values are still
		// validated below.
		points := 0
		if a.Points != nil {
			points = *a.Points
		}
		target := 1.0
		if a.Target != nil {
			target = *a.Target
		}
		d := Definition{
			Title: title, ID: a.ID, Name: a.Name, Description: a.Description,
			Icon: a.Icon, Hidden: a.Hidden, Points: points, Target: target,
		}
		if err := ValidateDefinition(d); err != nil {
			return nil, err
		}
		if seen[d.ID] {
			return nil, fmt.Errorf("%w: duplicate achievement id %q", ErrInvalidDefinition, d.ID)
		}
		seen[d.ID] = true
		out = append(out, d)
	}
	return out, nil
}

// ValidateDefinition validates an achievement definition.
func ValidateDefinition(d Definition) error {
	if !validSlug(d.Title) {
		return fmt.Errorf("%w: invalid title", ErrInvalidDefinition)
	}
	if !validSlug(d.ID) {
		return fmt.Errorf("%w: invalid achievement id %q", ErrInvalidDefinition, d.ID)
	}
	name := strings.TrimSpace(d.Name)
	if name == "" || len(name) > MaxNameLen {
		return fmt.Errorf("%w: invalid achievement name", ErrInvalidDefinition)
	}
	if len(d.Description) > MaxDescriptionLen {
		return fmt.Errorf("%w: description too long", ErrInvalidDefinition)
	}
	if len(d.Icon) > MaxIconLen {
		return fmt.Errorf("%w: icon path too long", ErrInvalidDefinition)
	}
	if d.Icon != "" {
		if strings.HasPrefix(d.Icon, "/") || strings.Contains(d.Icon, "..") || strings.ContainsAny(d.Icon, "\\\x00") {
			return fmt.Errorf("%w: icon must be a relative asset path", ErrInvalidDefinition)
		}
	}
	if d.Points < 0 {
		return fmt.Errorf("%w: points must be >= 0", ErrInvalidDefinition)
	}
	if math.IsNaN(d.Target) || math.IsInf(d.Target, 0) || d.Target <= 0 {
		return fmt.Errorf("%w: target must be a positive finite number", ErrInvalidDefinition)
	}
	return nil
}

// ValidateProgress checks a progress value against the definition target.
func ValidateProgress(d Definition, value float64) error {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > d.Target {
		return fmt.Errorf("%w: progress must be in [0, %g]", ErrInvalidProgress, d.Target)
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
