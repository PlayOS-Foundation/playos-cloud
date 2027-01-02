// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

type rsaKey struct {
	pub *rsa.PublicKey
}

type idClaims struct {
	Sub               string   `json:"sub"`
	Email             string   `json:"email"`
	PreferredUsername string   `json:"preferred_username"`
	Issuer            string   `json:"iss"`
	Audience          any      `json:"aud"`
	Nonce             string   `json:"nonce"`
	Exp               int64    `json:"exp"`
	Roles             []string `json:"roles"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

// rolesFromClaims merges top-level `roles` and `realm_access.roles`, deduped.
func rolesFromClaims(c idClaims) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, r := range append(append([]string{}, c.Roles...), c.RealmAccess.Roles...) {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

type jwksDoc struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func (s *Server) verifyIDToken(raw, wantNonce string) (idClaims, error) {
	var claims idClaims
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return claims, errors.New("malformed id_token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, errors.New("malformed id_token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" || header.Kid == "" {
		return claims, errors.New("unsupported id_token algorithm")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, errors.New("malformed id_token signature")
	}
	key, err := s.jwksKey(header.Kid)
	if err != nil {
		return claims, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key.pub, crypto.SHA256, digest[:], sig); err != nil {
		return claims, errors.New("id_token signature invalid")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, errors.New("malformed id_token payload")
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return claims, errors.New("malformed id_token claims")
	}
	if strings.TrimRight(claims.Issuer, "/") != s.cfg.Issuer {
		return claims, errors.New("id_token issuer mismatch")
	}
	if !audienceContains(claims.Audience, s.cfg.ClientID) {
		return claims, errors.New("id_token audience mismatch")
	}
	if wantNonce != "" && claims.Nonce != wantNonce {
		return claims, errors.New("id_token nonce mismatch")
	}
	if claims.Exp <= s.cfg.Now().Unix()-60 {
		return claims, errors.New("id_token expired")
	}
	if claims.Sub == "" {
		return claims, errors.New("id_token has no subject")
	}
	return claims, nil
}

func audienceContains(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func (s *Server) jwksKey(kid string) (rsaKey, error) {
	s.jwksMu.Lock()
	if k, ok := s.jwksCache[kid]; ok {
		s.jwksMu.Unlock()
		return k, nil
	}
	s.jwksMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.JWKSURL, nil)
	if err != nil {
		return rsaKey{}, err
	}
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return rsaKey{}, fmt.Errorf("JWKS unreachable")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return rsaKey{}, fmt.Errorf("JWKS fetch failed")
	}
	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return rsaKey{}, fmt.Errorf("JWKS invalid")
	}
	s.jwksMu.Lock()
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || k.Kid == "" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e <= 1 || len(nb) == 0 {
			continue
		}
		s.jwksCache[k.Kid] = rsaKey{pub: &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}}
	}
	s.jwksMu.Unlock()
	if k, ok := s.jwksCache[kid]; ok {
		return k, nil
	}
	return rsaKey{}, fmt.Errorf("id_token signing key not found")
}
