package app

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/razzie-cloud/access-gateway/internal/config"
	"github.com/razzie-cloud/access-gateway/internal/logging"
)

var eligibilityName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

func (s *Server) StartEligibility(apps []config.EligibilityApp) (closeAll func(), err error) {
	type endpoint struct {
		listener net.Listener
		server   *http.Server
	}
	var endpoints []endpoint
	stop := func() {
		for _, e := range endpoints {
			_ = e.server.Close()
			_ = e.listener.Close()
		}
	}
	defer func() {
		if err != nil {
			stop()
		}
	}()
	names := make(map[string]bool)
	tokens := make(map[string]bool)
	for _, app := range apps {
		if !eligibilityName.MatchString(app.Name) || names[app.Name] {
			return nil, errors.New("invalid or duplicate eligibility app name")
		}
		names[app.Name] = true
		origin, err := publicOrigin(app.Origin)
		if err != nil || origin != app.Origin {
			return nil, errors.New("eligibility requires an exact public app origin")
		}
		token, err := eligibilityToken(app.TokenFile)
		if err != nil {
			return nil, err
		}
		if tokens[strings.ToLower(token)] {
			return nil, errors.New("eligibility apps require distinct tokens")
		}
		tokens[strings.ToLower(token)] = true
		address, err := eligibilityAddress(app.Subnet)
		if err != nil {
			return nil, err
		}
		if app.Port == 0 {
			app.Port = 8081
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(address, strconv.Itoa(int(app.Port))))
		if err != nil {
			return nil, errors.New("cannot bind Gateway eligibility listener")
		}
		mux := http.NewServeMux()
		mux.Handle("POST /internal/"+app.Name+"/eligible", s.eligibility(origin, token))
		server := &http.Server{
			Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
			IdleTimeout: 2 * time.Second, MaxHeaderBytes: 8 << 10, ErrorLog: logging.ServerLogger(),
		}
		endpoints = append(endpoints, endpoint{listener, server})
	}
	// Start serving only after every private listener is bound.
	for _, e := range endpoints {
		go func() { _ = e.server.Serve(e.listener) }()
	}
	return stop, nil
}

func eligibilityToken(path string) (string, error) {
	const maxBytes = 256
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read eligibility token file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	token := strings.TrimSpace(string(raw))
	decoded, decodeErr := hex.DecodeString(token)
	if err != nil || len(raw) > maxBytes || decodeErr != nil || len(decoded) != 32 {
		return "", errors.New("invalid eligibility token file")
	}
	return token, nil
}

// Bind only the interface on the dedicated private network.
func eligibilityAddress(subnet string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil || !prefix.Addr().IsPrivate() && !prefix.Addr().IsLoopback() {
		return "", errors.New("Gateway eligibility requires a private interface subnet")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", errors.New("cannot inspect Gateway interfaces")
	}
	var address string
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !prefix.Contains(p.Addr()) || (!p.Addr().IsPrivate() && !p.Addr().IsLoopback()) {
			continue
		}
		if address != "" {
			return "", errors.New("multiple Gateway addresses match eligibility subnet")
		}
		address = p.Addr().String()
	}
	if address == "" {
		return "", errors.New("no Gateway address matches eligibility subnet")
	}
	return address, nil
}

func (s *Server) eligibility(origin, token string) http.HandlerFunc {
	authorization := "Bearer " + token
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.Header.Values("Authorization")) != 1 ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(authorization)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 128)
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		var in struct {
			Owner uuid.UUID `json:"owner"`
		}
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || in.Owner == uuid.Nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !s.allowedAppOrigin(origin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
		defer cancel()
		var allowed bool
		err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND NOT disabled)", in.Owner[:]).Scan(&allowed)
		switch {
		case err != nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		case !allowed:
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
