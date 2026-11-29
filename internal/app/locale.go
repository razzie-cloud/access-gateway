package app

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/razzie-cloud/access-gateway/internal/web"
)

func requestLanguage(r *http.Request) web.Language {
	return web.SelectLanguage(strings.Join(r.Header.Values("Accept-Language"), ","))
}

func setLanguageHeader(w http.ResponseWriter, locale web.Language) {
	w.Header().Set("Content-Language", locale.Tag())
	w.Header().Add("Vary", "Accept-Language")
}

func (d viewData) SessionDeleteDescription(session sessionView) string {
	switch count := len(session.Apps); count {
	case 0:
		return d.T("End the gateway session for %s (%s)?", session.DeviceName, session.Username)
	case 1:
		return d.T("End the gateway session for %s (%s) and delete its app session?", session.DeviceName, session.Username)
	default:
		return d.T("End the gateway session for %s (%s) and delete all %d of its app sessions?", session.DeviceName, session.Username, count)
	}
}

func (d viewData) BrowserMessages() string {
	messages := make(map[string]string)
	for _, source := range []string{
		"Registration link copied.",
		"Unable to copy automatically. Copy the selected link manually.",
		"Choose your username and create your first passkey to join Razzie Cloud.",
		"Your first passkey is required to create an account. One-time login is available for existing accounts.",
		"Open a complete registration link, or ask for a new one.",
		"Create your first passkey to set up your account.",
		"The new passkey is unavailable. Open the account page to sign in.",
		"Complete the passkey prompt on your device.",
		"Complete the passkey prompt to sign in.",
		"No credential was returned. You can try again.",
		"Passkeys require a supported browser and HTTPS (or localhost).",
		"Sign in with your new passkey",
		"Signed in.",
		"Passkey registered. Sign-in did not complete: {error} Choose “Sign in with your new passkey” to retry.",
		"The request failed. Please try again.",
		"Unable to reach the gateway. Please try again.",
		"Unable to reach the gateway. Refresh Users to check their current state before retrying.",
		"The passkey prompt closed or timed out. Try again.",
		"This authenticator already has a passkey for the account.",
	} {
		messages[source] = d.T(source)
	}

	// Only the known, public API messages can reach the WebAuthn status area.
	errors := make(map[string]string)
	for source, message := range map[string]string{
		"bad json":                                    "The request couldn’t be read. Please return to the app and try again.",
		"application/json required":                   "The request uses an unsupported format.",
		"request origin not allowed":                  "This request came from an unrecognized page.",
		"too many requests; try again later":          "You’ve made too many requests in a short time.",
		"invalid, expired or used registration token": "This registration link is unavailable. Ask for a new one.",
		linkUnavailableMessage:                        "This registration link is unavailable. Ask for a new one.",
		"device name must contain 1–80 characters without control characters": "Device name must contain 1–80 characters without control characters",
		"ambiguous registration":                                      "Open your registration link again, or return to the account page.",
		usernameValidationMessage:                                     usernameValidationMessage,
		"That username already exists; choose another":                "That username already exists; choose another",
		"username and bootstrap token required":                       "Enter your username and bootstrap token.",
		"registration closed":                                         "The administrator account has already been set up.",
		"session storage unavailable":                                 "Session storage unavailable",
		"session storage unavailable; try again later":                "Session storage unavailable",
		"missing sid":                                                 "Your registration session is missing. Please start registration again.",
		"registration session expired":                                "Your registration session expired. Please start registration again.",
		"registration requirements changed; start registration again": "Registration requirements changed. Please start registration again.",
		"webauthn finish failed":                                      "The passkey could not be verified. Try again.",
		"a discoverable passkey is required":                          "Save a passkey that can be selected from your device.",
		"That username already exists; choose another and start registration again": "That username already exists; choose another and start registration again",
		"registration link expired, used, or bootstrap already completed":           "Registration has already been completed or has expired. Open the account page to continue.",
		loginFailureMessage:                  "Sign-in failed. Check your passkey and try again.",
		"unable to sign in; try again later": "Unable to sign in. Try again later.",
		"failed to complete login":           "Unable to sign in. Try again later.",
	} {
		errors[source] = d.T(message)
	}

	data, _ := json.Marshal(struct {
		Text   map[string]string `json:"text"`
		Errors map[string]string `json:"errors"`
	}{messages, errors})
	return string(data)
}
