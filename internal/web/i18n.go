// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"strings"
)

// Sprint 150: inline-page localization for the BFF-hosted /activate page and
// the sign-in error page. Locale selection: ?lang= (allowlisted) -> the shared
// playos.lang cookie -> Accept-Language prefix -> en. Missing keys fall back to
// English; the maps are static so no request ever fetches locale files.
var webLocales = []string{"en", "de"}

var webMessages = map[string]map[string]string{
	"en": {
		"activate.title":               "Link your device — PlayOSUniverse",
		"activate.brand_sub":           "PlayOSUniverse account",
		"activate.kicker":              "PlayOSUniverse",
		"activate.h1":                  "Link your PlayOS device",
		"activate.signed_in_as":        "Signed in as",
		"activate.sub_signed_out":      "Enter the code shown on your PlayOS device screen. You will be asked to sign in first.",
		"activate.code_label":          "Device code",
		"activate.continue":            "Continue",
		"activate.sign_out":            "Sign out",
		"activate.sign_in":             "Sign in to PlayOSUniverse",
		"activate.footer_tagline":      "One account across your console",
		"activate.error_invalid_code":  "Enter a valid device code, like ABCD-EFGH.",
		"activate.error_misconfigured": "Activation is misconfigured.",
		"activate.language":            "Language",
		"error.title":                  "Sign-in error — PlayOSUniverse",
		"error.h1":                     "Sign-in error",
		"error.retry":                  "Try again",
	},
	"de": {
		"activate.title":               "Gerät verknüpfen — PlayOSUniverse",
		"activate.brand_sub":           "PlayOSUniverse-Konto",
		"activate.kicker":              "PlayOSUniverse",
		"activate.h1":                  "Ihr PlayOS-Gerät verknüpfen",
		"activate.signed_in_as":        "Angemeldet als",
		"activate.sub_signed_out":      "Geben Sie den Code ein, der auf dem Bildschirm Ihres PlayOS-Geräts angezeigt wird. Sie werden zuerst zur Anmeldung aufgefordert.",
		"activate.code_label":          "Gerätecode",
		"activate.continue":            "Weiter",
		"activate.sign_out":            "Abmelden",
		"activate.sign_in":             "Bei PlayOSUniverse anmelden",
		"activate.footer_tagline":      "Ein Konto für Ihre Konsole",
		"activate.error_invalid_code":  "Geben Sie einen gültigen Gerätecode ein, z. B. ABCD-EFGH.",
		"activate.error_misconfigured": "Die Aktivierung ist nicht richtig konfiguriert.",
		"activate.language":            "Sprache",
		"error.title":                  "Anmeldefehler — PlayOSUniverse",
		"error.h1":                     "Anmeldefehler",
		"error.retry":                  "Erneut versuchen",
	},
}

func normalizeWebLocale(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return ""
	}
	if idx := strings.IndexAny(value, "-_"); idx > 0 {
		value = value[:idx]
	}
	for _, code := range webLocales {
		if value == code {
			return value
		}
	}
	return ""
}

func webLocaleFor(r *http.Request) string {
	if raw := r.URL.Query().Get("lang"); raw != "" {
		if loc := normalizeWebLocale(raw); loc != "" {
			return loc
		}
	}
	if c, err := r.Cookie("playos.lang"); err == nil {
		if loc := normalizeWebLocale(c.Value); loc != "" {
			return loc
		}
	}
	if header := r.Header.Get("Accept-Language"); header != "" {
		for _, part := range strings.Split(header, ",") {
			tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
			if loc := normalizeWebLocale(tag); loc != "" {
				return loc
			}
		}
	}
	return "en"
}

func webText(locale, key string) string {
	if msgs := webMessages[locale]; msgs != nil {
		if value, ok := msgs[key]; ok && value != "" {
			return value
		}
	}
	if value, ok := webMessages["en"][key]; ok {
		return value
	}
	return ""
}

// setLocaleCookie remembers an explicit ?lang= choice for /activate and the
// error page (shared with the static site's localStorage key name).
func (s *Server) setLocaleCookie(w http.ResponseWriter, lang string) {
	if normalizeWebLocale(lang) == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "playos.lang",
		Value:    lang,
		Path:     "/",
		MaxAge:   60 * 60 * 24 * 365,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}
