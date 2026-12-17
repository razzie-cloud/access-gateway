package app

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/razzie-cloud/access-gateway/internal/config"
	"github.com/stretchr/testify/require"
)

func TestEligibilityPolicy(t *testing.T) {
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
		s.eligibility(origin, token)(w, r)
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

func TestEligibilityListeners(t *testing.T) {
	s := &Server{cfg: Config{Origin: "https://login.example", ForwardAuthOrigins: []string{"https://watchtower.example"}}}
	dir := t.TempDir()
	var reserved []net.Listener
	makeApp := func(name, token string) config.EligibilityApp {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		reserved = append(reserved, l)
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, []byte(token), 0600))
		return config.EligibilityApp{Name: name, Origin: "https://" + name + ".example", Subnet: "127.0.0.1/32", Port: uint16(l.Addr().(*net.TCPAddr).Port), TokenFile: file}
	}
	firstToken, secondToken := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	first, second := makeApp("watchtower", firstToken), makeApp("reports", secondToken)
	for _, l := range reserved {
		require.NoError(t, l.Close())
	}

	for _, change := range []func(*config.EligibilityApp){
		func(a *config.EligibilityApp) { a.Name = "bad/path" },
		func(a *config.EligibilityApp) { a.Name = first.Name },
		func(a *config.EligibilityApp) { a.TokenFile = first.TokenFile },
		func(a *config.EligibilityApp) { a.Origin = "https://*.example" },
		func(a *config.EligibilityApp) { a.Subnet = "192.0.2.0/24" },
		func(a *config.EligibilityApp) { a.Port = first.Port },
	} {
		invalid := second
		change(&invalid)
		_, err := s.StartEligibility([]config.EligibilityApp{first, invalid})
		require.Error(t, err)
	}
	// Reusing the first port verifies rollback after partial startup.
	stop, err := s.StartEligibility([]config.EligibilityApp{first, second})
	require.NoError(t, err)
	defer stop()
	client := &http.Client{Timeout: 2 * time.Second}
	check := func(port uint16, name, token, body string, status int) {
		t.Helper()
		url := fmt.Sprintf("http://127.0.0.1:%d/internal/%s/eligible", port, name)
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, status, resp.StatusCode)
	}
	check(first.Port, first.Name, firstToken, "{}", http.StatusBadRequest)
	check(first.Port, second.Name, secondToken, "{}", http.StatusNotFound)
	check(second.Port, second.Name, firstToken, "{}", http.StatusUnauthorized)
	check(second.Port, second.Name, secondToken, fmt.Sprintf(`{"owner":%q}`, uuid.New()), http.StatusForbidden)
}
