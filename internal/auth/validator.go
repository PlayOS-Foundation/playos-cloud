// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PlayOS-Foundation/playos-cloud/internal/tenancy"
)

type Claims struct {
	Sub               string
	Email             string
	PreferredUsername string
	Tenant            string
	Issuer            string
	Azp               string
	Exp               int64
	Iat               int64
	Roles             []string
}

// HasRole reports whether the token carries the given realm role
// (from realm_access.roles or the top-level roles claim).
func (c Claims) HasRole(role string) bool {
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func extractRoles(raw map[string]any) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	addList := func(v any) {
		list, ok := v.([]any)
		if !ok {
			return
		}
		for _, item := range list {
			if name, ok := item.(string); ok && name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	addList(raw["roles"])
	if ra, ok := raw["realm_access"].(map[string]any); ok {
		addList(ra["roles"])
	}
	return out
}

type cachedSet struct {
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

type Validator struct {
	cfg     *tenancy.Config
	client  *http.Client
	mu      sync.Mutex
	cache   map[string]cachedSet
	skew    int64
	nowFunc func() time.Time
}

func NewValidator(cfg *tenancy.Config) *Validator {
	return &Validator{
		cfg:     cfg,
		client:  &http.Client{Timeout: 5 * time.Second},
		cache:   make(map[string]cachedSet),
		skew:    60,
		nowFunc: time.Now,
	}
}

// Validate checks a Bearer access token against the configured tenant issuer.
func (v *Validator) Validate(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("malformed token")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("bad header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil || header.Alg != "RS256" || header.Kid == "" {
		return Claims{}, fmt.Errorf("unsupported token algorithm")
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("bad payload")
	}
	var raw map[string]any
	if err := json.Unmarshal(cb, &raw); err != nil {
		return Claims{}, fmt.Errorf("bad payload")
	}
	iss, _ := raw["iss"].(string)
	iss = strings.TrimRight(iss, "/")
	tenant, ok := v.cfg.ByIssuer[iss]
	if !ok {
		return Claims{}, fmt.Errorf("unknown issuer")
	}
	pub, err := v.keyFor(ctx, tenant, header.Kid)
	if err != nil {
		return Claims{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return Claims{}, fmt.Errorf("bad signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return Claims{}, fmt.Errorf("invalid signature")
	}

	now := v.nowFunc().Unix()
	exp := num(raw["exp"])
	iat := num(raw["iat"])
	if exp == 0 || now > exp+v.skew {
		return Claims{}, fmt.Errorf("token expired")
	}
	if iat > now+v.skew {
		return Claims{}, fmt.Errorf("token not yet valid")
	}
	claimTenant, _ := raw["tenant"].(string)
	if claimTenant == "" || claimTenant != tenant.Name {
		return Claims{}, fmt.Errorf("tenant mismatch")
	}
	azp, _ := raw["azp"].(string)
	if azp == "" || !v.cfg.AllowedClients[azp] {
		return Claims{}, fmt.Errorf("client not allowed")
	}
	sub, _ := raw["sub"].(string)
	if sub == "" {
		return Claims{}, fmt.Errorf("missing subject")
	}
	c := Claims{Sub: sub, Issuer: tenant.Issuer, Tenant: tenant.Name, Azp: azp, Exp: exp, Iat: iat}
	c.Email, _ = raw["email"].(string)
	c.PreferredUsername, _ = raw["preferred_username"].(string)
	c.Roles = extractRoles(raw)
	return c, nil
}

func num(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func (v *Validator) keyFor(ctx context.Context, t tenancy.Tenant, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	set, ok := v.cache[t.Issuer]
	if ok && time.Since(set.fetched) < 24*time.Hour {
		if k := set.keys[kid]; k != nil {
			v.mu.Unlock()
			return k, nil
		}
	}
	v.mu.Unlock()
	keys, err := v.fetchKeys(ctx, t.JWKSURL)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.cache[t.Issuer] = cachedSet{keys: keys, fetched: time.Now()}
	v.mu.Unlock()
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown key id")
}

func (v *Validator) fetchKeys(ctx context.Context, url string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]*rsa.PublicKey)
	for _, jwk := range doc.Keys {
		if jwk.Kty != "RSA" || jwk.Kid == "" || jwk.N == "" || jwk.E == "" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil || len(eb) > 8 {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e < 3 {
			continue
		}
		out[jwk.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable RSA keys")
	}
	return out, nil
}
