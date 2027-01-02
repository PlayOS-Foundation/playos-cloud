// SPDX-License-Identifier: AGPL-3.0-only

package saves

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// ServiceName is the ticket audience / PLAYOS_SERVICE_NAME for saves.
	ServiceName = "saves"

	DefaultMaxBytes      = 4 * 1024 * 1024
	DefaultMaxSlots      = 32
	DefaultMaxTotalBytes = 64 * 1024 * 1024
	HardMaxBytes         = 16 * 1024 * 1024
	HardMaxSlots         = 128
)

var (
	slotRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	shaRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidSlot reports whether slot matches the public save-slot grammar.
func ValidSlot(slot string) bool { return slotRE.MatchString(slot) }

// ValidSHA256 reports whether sha is 64 lowercase hex characters.
func ValidSHA256(sha string) bool { return shaRE.MatchString(sha) }

// Limits are the per-account/title quotas enforced by the service.
type Limits struct {
	MaxBytes      int64
	MaxSlots      int
	MaxTotalBytes int64
}

// Validate checks configured limits against the hard bounds.
func (l Limits) Validate() error {
	if l.MaxBytes < 1 || l.MaxBytes > HardMaxBytes {
		return fmt.Errorf("max bytes must be 1..%d", HardMaxBytes)
	}
	if l.MaxSlots < 1 || l.MaxSlots > HardMaxSlots {
		return fmt.Errorf("max slots must be 1..%d", HardMaxSlots)
	}
	if l.MaxTotalBytes < l.MaxBytes {
		return fmt.Errorf("max total bytes must be >= max bytes")
	}
	return nil
}

// DefaultLimits returns the documented defaults.
func DefaultLimits() Limits {
	return Limits{MaxBytes: DefaultMaxBytes, MaxSlots: DefaultMaxSlots, MaxTotalBytes: DefaultMaxTotalBytes}
}

// ParseLimits reads PLAYOS_SAVES_MAX_BYTES, PLAYOS_SAVES_MAX_SLOTS and
// PLAYOS_SAVES_MAX_TOTAL_BYTES from getenv, falling back to defaults.
func ParseLimits(getenv func(string) string) (Limits, error) {
	l := DefaultLimits()
	parse := func(key string, dst *int64) error {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			return nil
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid %s %q", key, raw)
		}
		*dst = n
		return nil
	}
	maxBytes := l.MaxBytes
	maxSlots := int64(l.MaxSlots)
	maxTotal := l.MaxTotalBytes
	if err := parse("PLAYOS_SAVES_MAX_BYTES", &maxBytes); err != nil {
		return Limits{}, err
	}
	if err := parse("PLAYOS_SAVES_MAX_SLOTS", &maxSlots); err != nil {
		return Limits{}, err
	}
	if err := parse("PLAYOS_SAVES_MAX_TOTAL_BYTES", &maxTotal); err != nil {
		return Limits{}, err
	}
	l.MaxBytes = maxBytes
	l.MaxSlots = int(maxSlots)
	l.MaxTotalBytes = maxTotal
	if err := l.Validate(); err != nil {
		return Limits{}, err
	}
	return l, nil
}

// ParseLimitsEnv is ParseLimits bound to os.Getenv.
func ParseLimitsEnv() (Limits, error) { return ParseLimits(os.Getenv) }

// Meta is the public save-slot metadata.
type Meta struct {
	Slot      string `json:"slot"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	UpdatedAt int64  `json:"updated_at"`
}

// ConflictError reports a base-version mismatch with the current metadata (nil when absent).
type ConflictError struct {
	Current *Meta
}

func (e *ConflictError) Error() string {
	if e.Current == nil {
		return "save slot does not exist (base version mismatch)"
	}
	return fmt.Sprintf("save slot %q is at version %d", e.Current.Slot, e.Current.Version)
}

var (
	ErrNotFound = errors.New("save slot not found")
	ErrQuota    = errors.New("save quota exceeded")
	ErrTooLarge = errors.New("save payload too large")
	ErrInvalid  = errors.New("invalid save request")
)

func metaFromRow(slot string, version int, sha string, size int64, updated time.Time) Meta {
	return Meta{Slot: slot, Version: version, SHA256: sha, Size: size, UpdatedAt: updated.Unix()}
}
