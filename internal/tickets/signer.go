// SPDX-License-Identifier: AGPL-3.0-only

package tickets

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type key struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

type Signer struct {
	keys   map[string]key
	active string
}

// ParseKeys parses PLAYOS_TICKET_KEYS: {"kid":"base64url-32-byte-seed"}.
func ParseKeys(raw, active string) (*Signer, error) {
	var seeds map[string]string
	if err := json.Unmarshal([]byte(raw), &seeds); err != nil {
		return nil, fmt.Errorf("PLAYOS_TICKET_KEYS: %w", err)
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("PLAYOS_TICKET_KEYS is empty")
	}
	s := &Signer{keys: make(map[string]key), active: active}
	for kid, enc := range seeds {
		if !validKID(kid) {
			return nil, fmt.Errorf("invalid ticket kid %q", kid)
		}
		seed, err := decodeB64(enc)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("ticket key %q must be a base64url 32-byte seed", kid)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		s.keys[kid] = key{kid: kid, priv: priv, pub: pub}
	}
	if active == "" {
		return nil, fmt.Errorf("PLAYOS_TICKET_ACTIVE_KID is required")
	}
	if _, ok := s.keys[active]; !ok {
		return nil, fmt.Errorf("PLAYOS_TICKET_ACTIVE_KID %q not in PLAYOS_TICKET_KEYS", active)
	}
	return s, nil
}

func validKID(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func decodeB64(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func encodeB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s *Signer) ActiveKID() string { return s.active }

// Sign builds an EdDSA JWT with the active key.
func (s *Signer) Sign(claims map[string]any) (string, error) {
	k, ok := s.keys[s.active]
	if !ok {
		return "", fmt.Errorf("active signing key missing")
	}
	header := map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": k.kid}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := encodeB64(hb) + "." + encodeB64(cb)
	sig := ed25519.Sign(k.priv, []byte(signingInput))
	return signingInput + "." + encodeB64(sig), nil
}

// Verify validates a ticket JWT (used by tests and optional server checks).
func (s *Signer) Verify(token string) (map[string]any, error) {
	parts := splitJWT(token)
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT")
	}
	hb, err := decodeB64(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, err
	}
	if header.Alg != "EdDSA" {
		return nil, fmt.Errorf("unexpected alg %q", header.Alg)
	}
	k, ok := s.keys[header.Kid]
	if !ok {
		return nil, fmt.Errorf("unknown kid %q", header.Kid)
	}
	sig, err := decodeB64(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("bad signature encoding")
	}
	if !ed25519.Verify(k.pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, fmt.Errorf("bad signature")
	}
	cb, err := decodeB64(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(cb, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func splitJWT(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

// JWKS returns the public JWK set for all configured keys.
func (s *Signer) JWKS() []byte {
	kids := make([]string, 0, len(s.keys))
	for kid := range s.keys {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	keys := make([]map[string]any, 0, len(kids))
	for _, kid := range kids {
		k := s.keys[kid]
		keys = append(keys, map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   encodeB64(k.pub),
			"kid": kid,
			"alg": "EdDSA",
			"use": "sig",
		})
	}
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

// TicketClaims stamps iat/exp (300s) and a caller-provided jti.
func TicketClaims(issuer, sub, service, tenant, title, jti string, now time.Time) map[string]any {
	iat := now.Unix()
	return map[string]any{
		"iss":    issuer,
		"sub":    sub,
		"aud":    service,
		"tenant": tenant,
		"title":  title,
		"iat":    iat,
		"exp":    iat + 300,
		"jti":    jti,
	}
}
