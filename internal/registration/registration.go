// SPDX-License-Identifier: AGPL-3.0-only

// Package registration creates PlayOSUniverse accounts through the Keycloak
// Admin API using a least-privilege service account. It always creates a
// player-only account and never accepts role or privilege fields.
package registration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	CodeInvalidRequest  = "invalid_request"
	CodeInvalidEmail    = "invalid_email"
	CodeInvalidUsername = "invalid_username"
	CodeWeakPassword    = "weak_password"
	CodeEmailInUse      = "email_in_use"
	CodeUsernameInUse   = "username_in_use"
	CodeRateLimited     = "rate_limited"
	CodeOffline         = "offline"
	CodeTimeout         = "timeout"
	CodeDenied          = "denied"
	CodeUnsupported     = "unsupported"
)

// Request is the device-submitted account creation payload.
type Request struct {
	Email       string `json:"email"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

// Result is the created account identity.
type Result struct {
	AccountID string
	Username  string
	Email     string
}

// Error carries one of the canonical registration error codes.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func NewError(code, message string) error {
	return &Error{Code: code, Message: message}
}

func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeOffline
}

var (
	emailRe    = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)
)

// Validate normalizes the request and enforces the shared account policy.
func Validate(req Request) (Request, error) {
	out := Request{
		Email:       strings.ToLower(strings.TrimSpace(req.Email)),
		Username:    strings.ToLower(strings.TrimSpace(req.Username)),
		Password:    req.Password,
		DisplayName: strings.TrimSpace(req.DisplayName),
	}
	if out.Email == "" || len(out.Email) > 255 || !emailRe.MatchString(out.Email) {
		return out, NewError(CodeInvalidEmail, "enter a valid email address")
	}
	if !usernameRe.MatchString(out.Username) {
		return out, NewError(CodeInvalidUsername, "use 3-32 lowercase letters, digits, dots, dashes or underscores")
	}
	if len(out.Password) < 10 || len(out.Password) > 255 {
		return out, NewError(CodeWeakPassword, "use a password of 10 to 255 characters")
	}
	if out.DisplayName == "" {
		out.DisplayName = out.Username
	}
	if len(out.DisplayName) > 64 {
		out.DisplayName = out.DisplayName[:64]
	}
	for _, r := range out.DisplayName {
		if r < 0x20 {
			return out, NewError(CodeInvalidRequest, "display name contains control characters")
		}
	}
	return out, nil
}

// Service talks to the Keycloak Admin API for one realm.
type Service struct {
	AdminURL     string
	ClientID     string
	ClientSecret string
	Realm        string
	Client       *http.Client
	Now          func() time.Time

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

func NewService(adminURL, clientID, clientSecret, realm string) *Service {
	return &Service{
		AdminURL:     strings.TrimRight(adminURL, "/"),
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Realm:        realm,
		Client:       &http.Client{Timeout: 10 * time.Second},
		Now:          time.Now,
	}
}

// Configured reports whether the admin client has every required value.
func (s *Service) Configured() bool {
	return s != nil && s.AdminURL != "" && s.ClientID != "" && s.ClientSecret != "" && s.Realm != ""
}

func (s *Service) adminPath(p string) string {
	return s.AdminURL + "/admin/realms/" + url.PathEscape(s.Realm) + p
}

func (s *Service) tokenURL() string {
	return s.AdminURL + "/realms/" + url.PathEscape(s.Realm) + "/protocol/openid-connect/token"
}

func (s *Service) accessToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.token != "" && s.Now().Before(s.tokenExp.Add(-30*time.Second)) {
		tok := s.token
		s.mu.Unlock()
		return tok, nil
	}
	s.mu.Unlock()

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", s.ClientID)
	form.Set("client_secret", s.ClientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURL(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", NewError(CodeOffline, "admin token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", transportError(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", NewError(CodeDenied, fmt.Sprintf("admin token rejected (%d)", resp.StatusCode))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return "", NewError(CodeDenied, "admin token response invalid")
	}
	ttl := tok.ExpiresIn
	if ttl <= 0 {
		ttl = 60
	}
	s.mu.Lock()
	s.token = tok.AccessToken
	s.tokenExp = s.Now().Add(time.Duration(ttl) * time.Second)
	s.mu.Unlock()
	return tok.AccessToken, nil
}

func transportError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
		return NewError(CodeTimeout, "identity provider timed out")
	}
	return NewError(CodeOffline, "identity provider unreachable")
}

func (s *Service) adminDo(ctx context.Context, method, path, token string, body any) (int, []byte, http.Header, error) {
	var raw []byte
	var reader io.Reader
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return 0, nil, nil, NewError(CodeInvalidRequest, "could not encode request")
		}
		reader = bytes.NewReader(raw)
		defer func() {
			for i := range raw {
				raw[i] = 0
			}
		}()
	}
	req, err := http.NewRequestWithContext(ctx, method, s.adminPath(path), reader)
	if err != nil {
		return 0, nil, nil, NewError(CodeOffline, "admin request failed")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.Client.Do(req)
	if err != nil {
		return 0, nil, nil, transportError(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, resp.Header, nil
}

func (s *Service) findUser(ctx context.Context, token, field, value string) (string, error) {
	q := url.Values{}
	q.Set(field, value)
	q.Set("exact", "true")
	status, body, _, err := s.adminDo(ctx, http.MethodGet, "/users?"+q.Encode(), token, nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", NewError(CodeOffline, fmt.Sprintf("user lookup failed (%d)", status))
	}
	var users []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	if err := json.Unmarshal(body, &users); err != nil {
		return "", NewError(CodeOffline, "user lookup response invalid")
	}
	if len(users) == 0 {
		return "", nil
	}
	return users[0].ID, nil
}

// CreateAccount validates and creates a player-only Keycloak account.
func (s *Service) CreateAccount(ctx context.Context, raw Request) (Result, error) {
	var out Result
	if !s.Configured() {
		return out, NewError(CodeUnsupported, "account creation is not configured")
	}
	req, err := Validate(raw)
	if err != nil {
		return out, err
	}
	token, err := s.accessToken(ctx)
	if err != nil {
		return out, err
	}
	if id, err := s.findUser(ctx, token, "email", req.Email); err != nil {
		return out, err
	} else if id != "" {
		return out, NewError(CodeEmailInUse, "this email is already registered")
	}
	if id, err := s.findUser(ctx, token, "username", req.Username); err != nil {
		return out, err
	} else if id != "" {
		return out, NewError(CodeUsernameInUse, "this username is already taken")
	}

	payload := map[string]any{
		"username":      req.Username,
		"email":         req.Email,
		"enabled":       true,
		"emailVerified": false,
		"firstName":     req.DisplayName,
		"lastName":      "Player",
		"credentials": []map[string]any{{
			"type":      "password",
			"value":     req.Password,
			"temporary": false,
		}},
	}
	status, body, hdr, err := s.adminDo(ctx, http.MethodPost, "/users", token, payload)
	if err != nil {
		return out, err
	}
	if status == http.StatusConflict {
		msg := strings.ToLower(string(body))
		if strings.Contains(msg, "email") {
			return out, NewError(CodeEmailInUse, "this email is already registered")
		}
		return out, NewError(CodeUsernameInUse, "this username is already taken")
	}
	if status != http.StatusCreated && status != http.StatusOK {
		if status == http.StatusBadRequest {
			return out, NewError(CodeInvalidRequest, "the identity provider rejected the account details")
		}
		return out, NewError(CodeOffline, fmt.Sprintf("account creation failed (%d)", status))
	}
	accountID := ""
	if loc := hdr.Get("Location"); loc != "" {
		if i := strings.LastIndex(loc, "/"); i >= 0 && i+1 < len(loc) {
			accountID = loc[i+1:]
		}
	}
	if accountID == "" {
		if id, err := s.findUser(ctx, token, "username", req.Username); err == nil {
			accountID = id
		}
	}
	if accountID == "" {
		return out, NewError(CodeOffline, "account was created but its id could not be read")
	}
	if err := s.verifyPlayerRole(ctx, token, accountID); err != nil {
		_, _, _, _ = s.adminDo(ctx, http.MethodDelete, "/users/"+url.PathEscape(accountID), token, nil)
		return out, err
	}
	return Result{AccountID: accountID, Username: req.Username, Email: req.Email}, nil
}

func (s *Service) verifyPlayerRole(ctx context.Context, token, userID string) error {
	status, body, _, err := s.adminDo(ctx, http.MethodGet,
		"/users/"+url.PathEscape(userID)+"/role-mappings/realm/composite", token, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return NewError(CodeDenied, fmt.Sprintf("role verification failed (%d)", status))
	}
	var roles []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &roles); err != nil {
		return NewError(CodeOffline, "role verification response invalid")
	}
	for _, r := range roles {
		if r.Name == "player" {
			return nil
		}
	}
	return NewError(CodeDenied, "the created user has no player role")
}

// GrantRealmRole grants a realm role (e.g. "publisher") to a Keycloak user
// using the least-privilege accountd admin service account.
func (s *Service) GrantRealmRole(ctx context.Context, userID, role string) error {
	if !s.Configured() {
		return NewError(CodeUnsupported, "keycloak admin client is not configured")
	}
	if userID == "" || role == "" || len(role) > 64 {
		return NewError(CodeInvalidRequest, "invalid user or role")
	}
	token, err := s.accessToken(ctx)
	if err != nil {
		return err
	}
	status, body, _, err := s.adminDo(ctx, http.MethodGet, "/roles/"+url.PathEscape(role), token, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return NewError(CodeDenied, fmt.Sprintf("realm role lookup failed (%d)", status))
	}
	var roleRep struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &roleRep); err != nil || roleRep.ID == "" || roleRep.Name == "" {
		return NewError(CodeOffline, "realm role response invalid")
	}
	payload := []map[string]any{{"id": roleRep.ID, "name": roleRep.Name}}
	status, _, _, err = s.adminDo(ctx, http.MethodPost,
		"/users/"+url.PathEscape(userID)+"/role-mappings/realm", token, payload)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK && status != http.StatusCreated {
		return NewError(CodeDenied, fmt.Sprintf("realm role grant failed (%d)", status))
	}
	return nil
}
