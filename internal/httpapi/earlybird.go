// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"net/http"

	"github.com/PlayOS-Foundation/playos-cloud/internal/auth"
)

// earlybirdBlocked reports whether the caller is an Early Bird account that
// must not use account features yet (Sprint 176). Every self-registration gets
// the realm role "earlybird"; admin and publisher are capability roles and
// bypass the gate.
func earlybirdBlocked(claims auth.Claims) bool {
	if !claims.HasRole("earlybird") {
		return false
	}
	return !claims.HasRole("admin") && !claims.HasRole("publisher")
}

// rejectEarlybird writes the canonical 403 response for an Early Bird account.
func rejectEarlybird(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, "earlybird",
		"Early Bird accounts are not active yet — PlayOSUniverse is coming soon.")
}
