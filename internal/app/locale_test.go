package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/razzie-cloud/access-gateway/internal/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGatewayNegotiatesBrowserLanguage(t *testing.T) {
	for _, tc := range []struct{ name, accept, locale, headline string }{
		{"default", "", "en", "Register this device"},
		{"regional Hungarian", "hu-HU, en;q=0.5", "hu", "Eszköz regisztrálása"},
		{"English preferred", "hu;q=0.2, en-US;q=0.8", "en", "Register this device"},
		{"unsupported", "fr-CA", "en", "Register this device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/register?lang=hu", nil)
			r.Header.Set("Accept-Language", tc.accept)
			r.AddCookie(&http.Cookie{Name: "language", Value: "hu"})
			w := httptest.NewRecorder()
			unitServer().handler().ServeHTTP(w, r)
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, tc.locale, w.Header().Get("Content-Language"))
			assert.Contains(t, w.Header().Values("Vary"), "Accept-Language")
			assert.Contains(t, w.Body.String(), `<html lang="`+tc.locale+`">`)
			assert.Contains(t, w.Body.String(), "<h1>"+tc.headline+"</h1>")
			assert.Contains(t, w.Body.String(), "data-messages=")
			assert.Empty(t, w.Header().Get("Set-Cookie"))
		})
	}
}

func TestGatewayLocalizesFragmentsAndErrors(t *testing.T) {
	s := unitServer()
	send := func(method, path, format string, hx bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader("{"))
		r.Header.Set("Accept", format)
		r.Header.Add("Accept-Language", "fr;q=0.8")
		r.Header.Add("Accept-Language", "hu-HU")
		if path == "/api/login/begin" {
			r.Header.Set("Origin", s.cfg.Origin)
			r.Header.Set("Content-Type", "application/json")
		}
		if hx {
			r.Header.Set("HX-Request", "true")
		}
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		return w
	}

	w := send(http.MethodGet, "/ui/registration-options?mode=login", "text/html", true)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "hu", w.Header().Get("Content-Language"))
	assert.Contains(t, w.Body.String(), "Bejelentkezés ebben a böngészőben")
	assert.Contains(t, w.Body.String(), `data-registration-mode="login"`)
	assert.NotContains(t, w.Body.String(), "<html")

	w = send(http.MethodPost, "/ui/devices/rename", "text/html", true)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "hu", w.Header().Get("Content-Language"))
	assert.Equal(t, "#devices-feedback", w.Header().Get("HX-Retarget"))
	assert.Contains(t, w.Body.String(), "A kérés forrása nem engedélyezett")

	w = send(http.MethodGet, "/forward_auth", "text/html", false)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, "hu", w.Header().Get("Content-Language"))
	assert.Contains(t, w.Body.String(), `<html lang="hu">`)
	assert.Contains(t, w.Body.String(), "Átmenetileg nem érhető el")
	assert.Contains(t, w.Header().Get("Content-Security-Policy"), "style-src https://auth.example;")
	assert.NotContains(t, w.Body.String(), "<script")

	w = send(http.MethodHead, "/forward_auth", "text/html", false)
	require.Equal(t, http.StatusMethodNotAllowed, w.Code)
	assert.Equal(t, "hu", w.Header().Get("Content-Language"))
	assert.Empty(t, w.Body.String())
	assert.Equal(t, http.MethodGet, w.Header().Get("Allow"))

	w = send(http.MethodPost, "/api/login/begin", "application/json", false)
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"error":"bad json"}`, w.Body.String())
	assert.Empty(t, w.Header().Get("Content-Language"))
}

func TestGatewayLocalizesActivityWithoutChangingDeviceNames(t *testing.T) {
	data := viewData{
		Language: web.Hungarian,
		User:     &User{Username: "Alice", IsAdmin: true},
		Sessions: []sessionView{{
			sessionSummary: sessionSummary{ID: "gateway", Username: "Alice"},
			DeviceName:     "<Phone> & Tablet",
			Apps:           []appSessionView{{}, {}},
		}},
	}
	var html bytes.Buffer
	require.NoError(t, templates.ExecuteTemplate(&html, "activity-sessions", data))
	assert.Contains(t, html.String(), "Aktív munkamenetek")
	assert.Contains(t, html.String(), "&lt;Phone&gt; &amp; Tablet")
	assert.Contains(t, html.String(), "2 alkalmazás-munkamenetét")
	assert.NotContains(t, html.String(), "<Phone>")

	var browser struct {
		Text, Errors map[string]string
	}
	require.NoError(t, json.Unmarshal([]byte(data.BrowserMessages()), &browser))
	assert.Equal(t, "Bejelentkeztél.", browser.Text["Signed in."])
	assert.Equal(t, "A bejelentkezés sikertelen. Ellenőrizd a jelkulcsodat, majd próbáld újra.", browser.Errors[loginFailureMessage])
}
