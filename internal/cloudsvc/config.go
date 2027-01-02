// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/PlayOS-Foundation/playos-cloud/internal/tenancy"
)

var slugRE = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// Config is the shared configuration for a PlayOSUniverse cloud service.
type Config struct {
	DatabaseURL        string
	ServiceName        string
	TicketIssuer       string
	TicketJWKSURL      string
	Tenants            map[string]string // tenant name -> issuer (validated by tenancy.ParseTenants)
	HTTPAddr           string
	RateLimitPerMinute int
	TrustForwarded     bool
}

// LoadConfig reads and validates the service configuration from the environment.
func LoadConfig() (Config, error) {
	return loadConfigFrom(os.Getenv)
}

func loadConfigFrom(getenv func(string) string) (Config, error) {
	cfg := Config{
		DatabaseURL:        strings.TrimSpace(getenv("DATABASE_URL")),
		ServiceName:        strings.TrimSpace(getenv("PLAYOS_SERVICE_NAME")),
		TicketIssuer:       strings.TrimRight(strings.TrimSpace(getenv("PLAYOS_TICKET_ISSUER")), "/"),
		HTTPAddr:           strings.TrimSpace(getenv("PLAYOS_HTTP_ADDR")),
		RateLimitPerMinute: 120,
	}
	if v := strings.TrimSpace(getenv("PLAYOS_RATE_LIMIT_PER_MINUTE")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("invalid PLAYOS_RATE_LIMIT_PER_MINUTE %q", v)
		}
		cfg.RateLimitPerMinute = n
	}
	switch strings.ToLower(strings.TrimSpace(getenv("PLAYOS_TRUST_FORWARDED"))) {
	case "1", "true", "yes":
		cfg.TrustForwarded = true
	}

	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if !slugRE.MatchString(cfg.ServiceName) {
		return Config{}, fmt.Errorf("PLAYOS_SERVICE_NAME must match %s", slugRE)
	}
	if cfg.TicketIssuer == "" {
		return Config{}, fmt.Errorf("PLAYOS_TICKET_ISSUER is required")
	}
	if err := validateURL(cfg.TicketIssuer, "PLAYOS_TICKET_ISSUER"); err != nil {
		return Config{}, err
	}
	cfg.TicketJWKSURL = strings.TrimSpace(getenv("PLAYOS_TICKET_JWKS_URL"))
	if cfg.TicketJWKSURL == "" {
		cfg.TicketJWKSURL = cfg.TicketIssuer + "/api/v1/.well-known/jwks.json"
	}
	if err := validateURL(cfg.TicketJWKSURL, "PLAYOS_TICKET_JWKS_URL"); err != nil {
		return Config{}, err
	}

	tenantsRaw := strings.TrimSpace(getenv("PLAYOS_TENANTS"))
	if tenantsRaw == "" {
		return Config{}, fmt.Errorf("PLAYOS_TENANTS is required")
	}
	tenants, _, err := tenancy.ParseTenants(tenantsRaw)
	if err != nil {
		return Config{}, fmt.Errorf("PLAYOS_TENANTS: %w", err)
	}
	cfg.Tenants = make(map[string]string, len(tenants))
	for name, t := range tenants {
		cfg.Tenants[name] = t.Issuer
	}

	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = ":8080"
	}
	return cfg, nil
}

func validateURL(raw, key string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%s must be an http(s) URL", key)
	}
	return nil
}
