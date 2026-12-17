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
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/razzie-cloud/access-gateway/internal/logging"
)

type WatchtowerConfig struct {
	Origin, Subnet, TokenFile string
}

func (s *Server) StartWatchtower(cfg WatchtowerConfig) (func(), error) {
	if cfg == (WatchtowerConfig{}) {
		return func() {}, nil
	}
	origin, err := publicOrigin(cfg.Origin)
	if err != nil || origin != cfg.Origin {
		return nil, errors.New("Watchtower requires its exact public origin")
	}
	token, err := watchtowerToken(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	address, err := eligibilityAddress(cfg.Subnet)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(address, "8081"))
	if err != nil {
		return nil, errors.New("cannot bind Gateway eligibility listener")
	}
	mux := http.NewServeMux()
	mux.Handle("POST /internal/watchtower/eligible", s.watchtowerEligibility(origin, token))
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		IdleTimeout: 2 * time.Second, MaxHeaderBytes: 8 << 10, ErrorLog: logging.ServerLogger(),
	}
	go func() { _ = server.Serve(listener) }()
	return func() { _ = server.Close() }, nil
}

func watchtowerToken(path string) (string, error) {
	const maxBytes = 256
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read Watchtower eligibility token file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	token := strings.TrimSpace(string(raw))
	decoded, decodeErr := hex.DecodeString(token)
	if err != nil || len(raw) > maxBytes || decodeErr != nil || len(decoded) != 32 {
		return "", errors.New("invalid Watchtower eligibility token file")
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
		if err != nil || !prefix.Contains(p.Addr()) {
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

func (s *Server) watchtowerEligibility(origin, token string) http.HandlerFunc {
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
