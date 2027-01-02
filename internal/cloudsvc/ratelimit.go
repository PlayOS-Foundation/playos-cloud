// SPDX-License-Identifier: AGPL-3.0-only

package cloudsvc

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rateWindow struct {
	start time.Time
	count int
}

// RateLimiter is a fixed-window per-key request limiter.
type RateLimiter struct {
	mu             sync.Mutex
	perMinute      int
	trustForwarded bool
	hits           map[string]rateWindow
	now            func() time.Time
}

// NewRateLimiter creates a limiter allowing perMinute requests per key (0 disables).
func NewRateLimiter(perMinute int, trustForwarded bool) *RateLimiter {
	return &RateLimiter{
		perMinute:      perMinute,
		trustForwarded: trustForwarded,
		hits:           make(map[string]rateWindow),
		now:            time.Now,
	}
}

// Allow reports whether key may make another request in the current minute window.
func (l *RateLimiter) Allow(key string) bool {
	if l == nil || l.perMinute <= 0 {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	if now.Sub(w.start) >= time.Minute {
		for k, v := range l.hits {
			if now.Sub(v.start) >= time.Minute {
				delete(l.hits, k)
			}
		}
		w = rateWindow{start: now}
	}
	if w.count >= l.perMinute {
		return false
	}
	w.count++
	l.hits[key] = w
	return true
}

// Middleware returns a handler that applies the rate limit. Authenticated requests
// are keyed by tenant/account; others by client IP.
func (l *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(l.keyFor(r)) {
			w.Header().Set("Retry-After", strconv.Itoa(60))
			WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests; try again later")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LimitRequests wraps next with a new limiter.
func LimitRequests(next http.Handler, perMinute int) http.Handler {
	return NewRateLimiter(perMinute, false).Middleware(next)
}

func (l *RateLimiter) keyFor(r *http.Request) string {
	if claims, ok := ClaimsFromContext(r.Context()); ok {
		return claims.Tenant + "/" + claims.Subject
	}
	if l.trustForwarded {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
				return first
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
