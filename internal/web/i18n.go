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
		"activate.blocked_title":       "Activation blocked — PlayOSUniverse Early Bird",
		"activate.blocked_kicker":      "Early Bird",
		"activate.blocked_h1":          "Activation blocked",
		"activate.blocked_reason":      "This PlayOSUniverse account is an Early Bird account. Account features — device linking, leaderboards, trophies and cloud saves — are not open yet, so this console cannot be linked to it.",
		"activate.blocked_hint":        "Switch to a PlayOSUniverse account that is already active, or create a new account. New accounts stay in Early Bird mode until PlayOSUniverse opens.",
		"activate.blocked_code":        "Device code",
		"activate.blocked_switch":      "Switch account",
		"activate.blocked_create":      "Create a new account",
		"activate.blocked_back":        "Back to playos.dev",
		"error.title":                  "Sign-in error — PlayOSUniverse",
		"error.h1":                     "Sign-in error",
		"error.retry":                  "Try again",
		"welcome.title":                "Welcome — PlayOSUniverse Early Bird",
		"welcome.brand_sub":            "PlayOSUniverse account",
		"welcome.kicker":               "Early Bird",
		"welcome.h1":                   "Welcome to PlayOSUniverse",
		"welcome.signed_in_as":         "Signed in as",
		"welcome.thanks":               "Thank you for joining PlayOS early! Your account is created and reserved as an Early Bird.",
		"welcome.soon":                 "PlayOSUniverse is still being built. There is nothing to set up right now — this is a placeholder for the things coming soon:",
		"welcome.coming_store":         "PlayOS Store and your library",
		"welcome.coming_devices":       "Linking your PlayOS device from the console",
		"welcome.coming_saves":         "Cloud saves across devices",
		"welcome.coming_trophies":      "Trophies, achievements and leaderboards",
		"welcome.coming_publishers":    "Publisher tools and self-service releases",
		"welcome.no_action":            "No further steps are needed from you. We will unlock these features for your account as soon as they open — thank you for being here early.",
		"welcome.sign_out":             "Sign out",
		"welcome.back_site":            "Back to playos.dev",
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
		"activate.blocked_title":       "Aktivierung blockiert — PlayOSUniverse Early Bird",
		"activate.blocked_kicker":      "Early Bird",
		"activate.blocked_h1":          "Aktivierung blockiert",
		"activate.blocked_reason":      "Dieses PlayOSUniverse-Konto ist ein Early-Bird-Konto. Kontofunktionen — Geräteverknüpfung, Bestenlisten, Trophäen und Cloud-Speicher — sind noch nicht geöffnet, daher kann diese Konsole nicht damit verknüpft werden.",
		"activate.blocked_hint":        "Wechseln Sie zu einem bereits aktiven PlayOSUniverse-Konto oder erstellen Sie ein neues Konto. Neue Konten bleiben im Early-Bird-Modus, bis PlayOSUniverse geöffnet wird.",
		"activate.blocked_code":        "Gerätecode",
		"activate.blocked_switch":      "Konto wechseln",
		"activate.blocked_create":      "Neues Konto erstellen",
		"activate.blocked_back":        "Zurück zu playos.dev",
		"error.title":                  "Anmeldefehler — PlayOSUniverse",
		"error.h1":                     "Anmeldefehler",
		"error.retry":                  "Erneut versuchen",
		"welcome.title":                "Willkommen — PlayOSUniverse Early Bird",
		"welcome.brand_sub":            "PlayOSUniverse-Konto",
		"welcome.kicker":               "Early Bird",
		"welcome.h1":                   "Willkommen bei PlayOSUniverse",
		"welcome.signed_in_as":         "Angemeldet als",
		"welcome.thanks":               "Danke, dass Sie früh bei PlayOS dabei sind! Ihr Konto wurde erstellt und als Early Bird reserviert.",
		"welcome.soon":                 "PlayOSUniverse wird noch gebaut. Derzeit gibt es nichts einzurichten — dies ist ein Platzhalter für alles, was bald kommt:",
		"welcome.coming_store":         "PlayOS Store und Ihre Bibliothek",
		"welcome.coming_devices":       "Verknüpfung Ihres PlayOS-Geräts direkt auf der Konsole",
		"welcome.coming_saves":         "Cloud-Speicherstände auf allen Geräten",
		"welcome.coming_trophies":      "Trophäen, Erfolge und Bestenlisten",
		"welcome.coming_publishers":    "Publisher-Werkzeuge und Self-Service-Veröffentlichungen",
		"welcome.no_action":            "Von Ihnen sind keine weiteren Schritte nötig. Wir schalten diese Funktionen für Ihr Konto frei, sobald sie verfügbar sind — danke, dass Sie früh dabei sind.",
		"welcome.sign_out":             "Abmelden",
		"welcome.back_site":            "Zurück zu playos.dev",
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
