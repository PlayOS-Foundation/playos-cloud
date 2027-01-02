// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	// ErrUnauthenticated marks a missing, malformed or invalid ticket.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrForbidden marks a valid ticket that is not allowed for this request.
	ErrForbidden = errors.New("forbidden")
	// ErrJWKSUnavailable marks a failure to fetch or parse the account JWKS.
	ErrJWKSUnavailable = errors.New("jwks unavailable")
)

const (
	jwksCacheTTL = 24 * time.Hour
	clockSkew    = 60 * time.Second
	maxTicketTTL = 300 * time.Second
)

// TicketClaims are the verified claims of an account service ticket.
type TicketClaims struct {
	Issuer    string
	Subject   string
	Audience  string
	Tenant    string
	Title     string
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type cachedJWKS struct {
	keys    map[string]ed25519.PublicKey
	fetched time.Time
}

// Verifier validates EdDSA account tickets against the account service JWKS.
type Verifier struct {
	cfg      Config
	service  string
	client   *http.Client
	fetchMu  sync.Mutex
	mu       sync.RWMutex
	cache    map[string]ed25519.PublicKey
	fetched  time.Time
	skew     time.Duration
	nowFunc  func() time.Time
}

// NewVerifier builds a ticket verifier from config. The JWKS is fetched lazily
// on first use and cached (refreshed on kid miss or after 24 h).
func NewVerifier(_ context.Context, cfg Config) (*Verifier, error) {
	if !slugRE.MatchString(cfg.ServiceName) {
		return nil, fmt.Errorf("invalid service name %q", cfg.ServiceName)
	}
	if cfg.TicketIssuer == "" || cfg.TicketJWKSURL == "" {
		return nil, fmt.Errorf("ticket issuer and JWKS URL are required")
	}
	if len(cfg.Tenants) == 0 {
		return nil, fmt.Errorf("at least one tenant is required")
	}
	return &Verifier{
		cfg:     cfg,
		service: cfg.ServiceName,
		client:  &http.Client{Timeout: 5 * time.Second},
		cache:   make(map[string]ed25519.PublicKey),
		skew:    clockSkew,
		nowFunc: time.Now,
	}, nil
}

// ServiceName is the configured audience.
func (v *Verifier) ServiceName() string { return v.service }

// VerifyTicket validates a ticket for the configured service audience.
func (v *Verifier) VerifyTicket(raw string) (TicketClaims, error) {
	return v.verifyTicket(context.Background(), raw, v.service)
}

func (v *Verifier) verifyTicket(ctx context.Context, raw, service string) (TicketClaims, error) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return TicketClaims{}, fmt.Errorf("%w: malformed ticket", ErrUnauthenticated)
	}
	hb, err := decodeB64(parts[0])
	if err != nil {
		return TicketClaims{}, fmt.Errorf("%w: bad header", ErrUnauthenticated)
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return TicketClaims{}, fmt.Errorf("%w: bad header", ErrUnauthenticated)
	}
	if header.Alg != "EdDSA" || header.Kid == "" {
		return TicketClaims{}, fmt.Errorf("%w: unsupported ticket algorithm", ErrUnauthenticated)
	}

	cb, err := decodeB64(parts[1])
	if err != nil {
		return TicketClaims{}, fmt.Errorf("%w: bad payload", ErrUnauthenticated)
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(cb, &rawClaims); err != nil {
		return TicketClaims{}, fmt.Errorf("%w: bad payload", ErrUnauthenticated)
	}
	sig, err := decodeB64(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return TicketClaims{}, fmt.Errorf("%w: bad signature encoding", ErrUnauthenticated)
	}
	pub, err := v.keyFor(ctx, header.Kid)
	if err != nil {
		return TicketClaims{}, err
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return TicketClaims{}, fmt.Errorf("%w: invalid signature", ErrUnauthenticated)
	}

	iss, _ := rawClaims["iss"].(string)
	if strings.TrimRight(iss, "/") != v.cfg.TicketIssuer {
		return TicketClaims{}, fmt.Errorf("%w: issuer mismatch", ErrUnauthenticated)
	}
	aud := audience(rawClaims["aud"])
	if aud == "" || aud != service {
		return TicketClaims{}, fmt.Errorf("%w: audience mismatch", ErrUnauthenticated)
	}
	tenant, _ := rawClaims["tenant"].(string)
	if tenant == "" || v.cfg.Tenants[tenant] == "" {
		return TicketClaims{}, fmt.Errorf("%w: unknown tenant", ErrUnauthenticated)
	}
	title, _ := rawClaims["title"].(string)
	if !slugRE.MatchString(title) {
		return TicketClaims{}, fmt.Errorf("%w: invalid title", ErrUnauthenticated)
	}
	sub, _ := rawClaims["sub"].(string)
	if !accountIDRE.MatchString(sub) {
		return TicketClaims{}, fmt.Errorf("%w: invalid subject", ErrUnauthenticated)
	}
	jti, _ := rawClaims["jti"].(string)
	if jti == "" {
		return TicketClaims{}, fmt.Errorf("%w: missing ticket id", ErrUnauthenticated)
	}
	iat := numericDate(rawClaims["iat"])
	exp := numericDate(rawClaims["exp"])
	now := v.nowFunc()
	if iat.IsZero() || exp.IsZero() {
		return TicketClaims{}, fmt.Errorf("%w: missing timestamps", ErrUnauthenticated)
	}
	if exp.Before(now.Add(-v.skew)) {
		return TicketClaims{}, fmt.Errorf("%w: ticket expired", ErrUnauthenticated)
	}
	if iat.After(now.Add(v.skew)) {
		return TicketClaims{}, fmt.Errorf("%w: ticket not yet valid", ErrUnauthenticated)
	}
	if exp.Sub(iat) > maxTicketTTL {
		return TicketClaims{}, fmt.Errorf("%w: ticket lifetime too long", ErrUnauthenticated)
	}
	return TicketClaims{
		Issuer:    iss,
		Subject:   sub,
		Audience:  aud,
		Tenant:    tenant,
		Title:     title,
		ID:        jti,
		IssuedAt:  iat,
		ExpiresAt: exp,
	}, nil
}

var accountIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func audience(v any) string {
	switch a := v.(type) {
	case string:
		return a
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func numericDate(v any) time.Time {
	switch n := v.(type) {
	case float64:
		if n > 0 {
			return time.Unix(int64(n), 0)
		}
	case json.Number:
		if i, err := n.Int64(); err == nil && i > 0 {
			return time.Unix(i, 0)
		}
	}
	return time.Time{}
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	if len(v.cache) > 0 && time.Since(v.fetched) < jwksCacheTTL {
		if k, ok := v.cache[kid]; ok {
			v.mu.RUnlock()
			return k, nil
		}
	}
	v.mu.RUnlock()

	keys, err := v.refreshJWKS(ctx, true)
	if err != nil {
		return nil, err
	}
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("%w: unknown ticket key %q", ErrUnauthenticated, kid)
}

// refreshJWKS fetches the JWKS once for concurrent callers.
func (v *Verifier) refreshJWKS(ctx context.Context, force bool) (map[string]ed25519.PublicKey, error) {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()

	v.mu.RLock()
	if !force && len(v.cache) > 0 && time.Since(v.fetched) < jwksCacheTTL {
		keys := cloneKeys(v.cache)
		v.mu.RUnlock()
		return keys, nil
	}
	v.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.TicketJWKSURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrJWKSUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.cache = keys
	v.fetched = time.Now()
	v.mu.Unlock()
	return cloneKeys(keys), nil
}

func parseJWKS(body []byte) (map[string]ed25519.PublicKey, error) {
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
			Alg string `json:"alg"`
			Use string `json:"use"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON", ErrJWKSUnavailable)
	}
	out := make(map[string]ed25519.PublicKey)
	for _, jwk := range doc.Keys {
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || jwk.Kid == "" || jwk.X == "" {
			continue
		}
		if jwk.Alg != "" && jwk.Alg != "EdDSA" {
			continue
		}
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		xb, err := decodeB64(jwk.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			continue
		}
		out[jwk.Kid] = ed25519.PublicKey(xb)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no usable Ed25519 keys", ErrJWKSUnavailable)
	}
	return out, nil
}

func cloneKeys(in map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
	out := make(map[string]ed25519.PublicKey, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func decodeB64(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
