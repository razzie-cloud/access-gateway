package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestWatchtowerEligibility(t *testing.T) {
	s := postgresServer(t)
	origin := "https://watchtower.example"
	token := strings.Repeat("ab", 32)
	s.cfg.ForwardAuthOrigins = []string{origin}
	u := addUser(t, s, "watchtower-owner", false)
	id, err := uuid.FromBytes(u.ID)
	require.NoError(t, err)
	request := func(body string, status int, headers ...string) {
		r := httptest.NewRequest(http.MethodPost, "http://private.example/internal/watchtower/eligible", strings.NewReader(body))
		for _, header := range headers {
			r.Header.Add("Authorization", header)
		}
		w := httptest.NewRecorder()
		s.watchtowerEligibility(origin, token)(w, r)
		require.Equal(t, status, w.Code)
		require.Empty(t, w.Body.String())
		require.Empty(t, w.Header().Get("Set-Cookie"))
	}
	auth := "Bearer " + token
	check := func(body string, status int) { request(body, status, auth) }
	body := fmt.Sprintf(`{"owner":%q}`, id)
	request(body, http.StatusUnauthorized)
	request(body, http.StatusUnauthorized, "Bearer "+strings.Repeat("aa", 32))
	request(body, http.StatusUnauthorized, auth, auth)
	check(body, http.StatusNoContent)
	check(fmt.Sprintf(`{"owner":%q}`, uuid.New()), http.StatusForbidden)
	check(fmt.Sprintf(`{"owner":%q,"audience":"other"}`, id), http.StatusBadRequest)
	s.cfg.ForwardAuthOrigins = []string{"https://other.example"}
	check(body, http.StatusForbidden)
	s.cfg.ForwardAuthOrigins = []string{origin}
	_, err = s.db.Exec("UPDATE users SET disabled=true WHERE id=$1", u.ID)
	require.NoError(t, err)
	check(body, http.StatusForbidden)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, s.cfg.Origin+"/internal/watchtower/eligible", strings.NewReader(body))
	r.Header.Set("Origin", s.cfg.Origin)
	r.Header.Set("Authorization", auth)
	s.handler().ServeHTTP(w, r)
	require.Equal(t, http.StatusNotFound, w.Code)
}
