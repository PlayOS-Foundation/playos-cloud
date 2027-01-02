// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PlayOS-Foundation/playos-cloud/internal/registration"
)

type fakeRegistrar struct {
	calls int
	req   registration.Request
	err   error
}

func (f *fakeRegistrar) CreateAccount(_ context.Context, req registration.Request) (registration.Result, error) {
	f.calls++
	f.req = req
	if f.err != nil {
		return registration.Result{}, f.err
	}
	return registration.Result{AccountID: "acct-new", Username: req.Username, Email: req.Email}, nil
}

func TestCreateAccountHandler(t *testing.T) {
	f := newFixture(t)
	reg := &fakeRegistrar{}
	f.server.SetRegistrar(reg, 10, false)

	rec := do(f.server, "POST", "/api/v1/accounts", "",
		`{"email":"new@example.com","username":"newuser","password":"1234567890","display_name":"New"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["ok"] != true || resp["account_id"] != "acct-new" || resp["username"] != "newuser" {
		t.Fatalf("unexpected body: %v", resp)
	}
	if reg.calls != 1 || reg.req.Email != "new@example.com" || reg.req.Password != "1234567890" {
		t.Fatalf("registrar input: %+v", reg.req)
	}

	// validation errors from the registrar map to 400
	reg.err = registration.NewError(registration.CodeWeakPassword, "weak")
	if rec := do(f.server, "POST", "/api/v1/accounts", "",
		`{"email":"a@b.test","username":"abc","password":"short"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("weak password status=%d", rec.Code)
	}
	reg.err = registration.NewError(registration.CodeEmailInUse, "taken")
	if rec := do(f.server, "POST", "/api/v1/accounts", "",
		`{"email":"a@b.test","username":"abc","password":"1234567890"}`); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate status=%d", rec.Code)
	}
	reg.err = registration.NewError(registration.CodeOffline, "offline")
	if rec := do(f.server, "POST", "/api/v1/accounts", "",
		`{"email":"a@b.test","username":"abc","password":"1234567890"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline status=%d", rec.Code)
	}
	// bad JSON / unknown fields / wrong content type
	reg.err = nil
	if rec := do(f.server, "POST", "/api/v1/accounts", "", `{"email":"a@b.test","extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d", rec.Code)
	}
	req := httptest.NewRequest("POST", "/api/v1/accounts", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "text/plain")
	rr := httptest.NewRecorder()
	f.server.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("content-type status=%d", rr.Code)
	}
}

func TestCreateAccountUnsupportedAndRateLimit(t *testing.T) {
	f := newFixture(t)
	if rec := do(f.server, "POST", "/api/v1/accounts", "",
		`{"email":"a@b.test","username":"abc","password":"1234567890"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured status=%d", rec.Code)
	}
	reg := &fakeRegistrar{}
	f.server.SetRegistrar(reg, 2, true)
	body := `{"email":"a@b.test","username":"abc","password":"1234567890"}`
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest("POST", "/api/v1/accounts", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "192.0.2.10")
		rr := httptest.NewRecorder()
		f.server.ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("attempt %d status=%d", i, rr.Code)
		}
	}
	req := httptest.NewRequest("POST", "/api/v1/accounts", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "192.0.2.10")
	rr := httptest.NewRecorder()
	f.server.ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit status=%d", rr.Code)
	}
}
