// SPDX-License-Identifier: AGPL-3.0-only

package tenancy

import (
	"fmt"
	"net/url"
	"strings"
)

// Tenant maps a tenant name to its realm issuer and optional JWKS URL.
type Tenant struct {
	Name    string
	Issuer  string
	JWKSURL string
}

type Config struct {
	Tenants        map[string]Tenant
	ByIssuer       map[string]Tenant
	AllowedClients map[string]bool
}

// ParseTenants parses PLAYOS_TENANTS: comma-separated tenant=issuer[|jwks_url].
func ParseTenants(raw string) (map[string]Tenant, map[string]Tenant, error) {
	tenants := make(map[string]Tenant)
	byIssuer := make(map[string]Tenant)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		eq := strings.Index(entry, "=")
		if eq <= 0 {
			return nil, nil, fmt.Errorf("invalid tenant entry %q", entry)
		}
		name := entry[:eq]
		rest := entry[eq+1:]
		issuer := rest
		jwks := ""
		if pipe := strings.Index(rest, "|"); pipe >= 0 {
			issuer = rest[:pipe]
			jwks = rest[pipe+1:]
		}
		issuer = strings.TrimRight(issuer, "/")
		if !validName(name) {
			return nil, nil, fmt.Errorf("invalid tenant name %q", name)
		}
		u, err := url.Parse(issuer)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, nil, fmt.Errorf("invalid issuer for tenant %q", name)
		}
		if jwks == "" {
			jwks = issuer + "/protocol/openid-connect/certs"
		} else {
			ju, err := url.Parse(jwks)
			if err != nil || (ju.Scheme != "https" && ju.Scheme != "http") || ju.Host == "" {
				return nil, nil, fmt.Errorf("invalid JWKS URL for tenant %q", name)
			}
		}
		t := Tenant{Name: name, Issuer: issuer, JWKSURL: jwks}
		tenants[name] = t
		byIssuer[issuer] = t
	}
	if len(tenants) == 0 {
		return nil, nil, fmt.Errorf("no tenants configured")
	}
	return tenants, byIssuer, nil
}

func ParseAllowedClients(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		raw = "playos-device"
	}
	out := make(map[string]bool)
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if c != "" {
			out[c] = true
		}
	}
	return out
}

func validName(s string) bool {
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
