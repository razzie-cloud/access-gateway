package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareConfig(t *testing.T, args ...string) {
	t.Helper()
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })
	os.Args = append([]string{"access-gateway"}, args...)
	for _, key := range []string{
		"ELIGIBILITY_APPS", "WATCHTOWER_ORIGIN", "WATCHTOWER_ELIGIBILITY_SUBNET", "WATCHTOWER_ELIGIBILITY_TOKEN_FILE",
		"BROKER_TOKEN_FILE", "BROKER_CA_FILE", "SERVICE_PORT", "HOME_ORIGIN", "LANDING_ORIGIN", "ORIGIN", "RP_ID", "RP_NAME", "FORWARD_AUTH_ORIGINS", "TRUSTED_PROXIES",
		"POSTGRES_URI", "POSTGRES_URI_FROM", "POSTGRES_PASSWORD_FILE",
		"REDIS_URI", "REDIS_URI_FROM", "REDIS_PASSWORD_FILE",
	} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	t.Setenv("REDIS_URI", "redis://localhost:6379/0")
}

func TestLoadDefaults(t *testing.T) {
	prepareConfig(t)
	t.Setenv("POSTGRES_URI", "postgres://user:pass@localhost/gateway")
	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, 8080, cfg.ServicePort)
	assert.Equal(t, "http://localhost:8080", cfg.Origin)
	assert.Equal(t, "localhost", cfg.RPID)
	assert.Equal(t, "Minimal WebAuthn", cfg.RPName)
	assert.Empty(t, cfg.ForwardAuthOrigins)
	assert.Empty(t, cfg.TrustedProxies)
}

func TestLoadGatewaySettings(t *testing.T) {
	for _, fromArgs := range []bool{false, true} {
		t.Run(fmt.Sprintf("fromArgs=%t", fromArgs), func(t *testing.T) {
			prepareConfig(t)
			values := []struct{ env, flag, value string }{
				{"SERVICE_PORT", "--port", "9090"},
				{"POSTGRES_URI", "--postgres-uri", "postgres://user:pass@db/gateway"},
				{"ORIGIN", "--origin", "https://login.example.com"},
				{"RP_ID", "--rp-id", "example.com"},
				{"RP_NAME", "--rp-name", "Gateway"},
				{"FORWARD_AUTH_ORIGINS", "--forward-auth-origins", "https://app.example.com,https://*.example.net"},
				{"REDIS_URI", "--redis-uri", "redis://sessions:6379/0"},
				{"TRUSTED_PROXIES", "--trusted-proxies", "10.0.0.0/24,127.0.0.1"},
				{"LANDING_ORIGIN", "--landing-origin", "http://localhost:9191"},
				{"HOME_ORIGIN", "--home-origin", "https://app.example.com"},
			}
			for _, v := range values {
				if fromArgs {
					// CLI settings must override the environment.
					t.Setenv(v.env, "1")
					os.Args = append(os.Args, v.flag, v.value)
				} else {
					t.Setenv(v.env, v.value)
				}
			}
			cfg, err := Load()
			require.NoError(t, err)
			require.NotNil(t, cfg)
			assert.Equal(t, 9090, cfg.ServicePort)
			assert.Equal(t, values[1].value, cfg.PostgresURI)
			assert.Equal(t, values[2].value, cfg.Origin)
			assert.Equal(t, values[3].value, cfg.RPID)
			assert.Equal(t, values[4].value, cfg.RPName)
			assert.Equal(t, values[5].value, cfg.ForwardAuthOrigins)
			assert.Equal(t, values[6].value, cfg.RedisURI)
			assert.Equal(t, values[7].value, cfg.TrustedProxies)
			assert.Equal(t, values[8].value, cfg.LandingOrigin)
			assert.Equal(t, values[9].value, cfg.HomeOrigin)
		})
	}
}

func TestLoadBrokerURIsAndPasswordFiles(t *testing.T) {
	prepareConfig(t)
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/instances/postgres/gateway/uri":
			fmt.Fprint(w, "postgres://pguser@db/gateway?sslmode=disable")
		case "/v1/instances/redis/gateway/uri":
			fmt.Fprint(w, "redis://redisuser@redis:6379/0")
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()
	t.Setenv("POSTGRES_URI", "postgres://unused/old")
	t.Setenv("REDIS_URI", "redis://unused/0")
	t.Setenv("POSTGRES_URI_FROM", broker.URL+"/v1/instances/postgres/gateway/uri")
	t.Setenv("REDIS_URI_FROM", broker.URL+"/v1/instances/redis/gateway/uri")
	passwordFile := filepath.Join(t.TempDir(), "password")
	require.NoError(t, os.WriteFile(passwordFile, []byte("p@ss:word"), 0600))
	t.Setenv("POSTGRES_PASSWORD_FILE", passwordFile)
	t.Setenv("REDIS_PASSWORD_FILE", passwordFile)
	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "postgres://pguser:p%40ss%3Aword@db/gateway?sslmode=disable", cfg.PostgresURI)
	assert.Equal(t, "redis://redisuser:p%40ss%3Aword@redis:6379/0", cfg.RedisURI)
}

func TestLoadRequiresPostgresURI(t *testing.T) {
	prepareConfig(t)
	cfg, err := Load()
	assert.Nil(t, cfg)
	assert.ErrorContains(t, err, "Postgres URI is required")
}

func TestLoadRequiresRedisURI(t *testing.T) {
	prepareConfig(t)
	t.Setenv("POSTGRES_URI", "postgres://user@db/gateway")
	t.Setenv("REDIS_URI", "")
	cfg, err := Load()
	assert.Nil(t, cfg)
	assert.ErrorContains(t, err, "Redis URI is required")
}

func TestRedisPasswordFileWithoutUsername(t *testing.T) {
	prepareConfig(t)
	t.Setenv("POSTGRES_URI", "postgres://user@db/gateway")
	t.Setenv("REDIS_URI", "rediss://sessions:6379/2")
	passwordFile := filepath.Join(t.TempDir(), "redis-password")
	require.NoError(t, os.WriteFile(passwordFile, []byte("p@ss:word\n"), 0600))
	t.Setenv("REDIS_PASSWORD_FILE", passwordFile)
	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "rediss://:p%40ss%3Aword@sessions:6379/2", cfg.RedisURI)
}

func TestLoadBrokerTokenAndTrustFlags(t *testing.T) {
	prepareConfig(t, "--broker-token-file", "/missing-token", "--broker-ca-file", "/missing-ca")
	t.Setenv("POSTGRES_URI", "postgres://u:p@db/gateway")
	if _, err := Load(); err == nil {
		t.Fatal("token option without discovery must fail")
	}
}

func TestEligibilityListeners(t *testing.T) {
	prepareConfig(t)
	t.Setenv("POSTGRES_URI", "postgres://user:pass@localhost/gateway")
	t.Setenv("WATCHTOWER_ORIGIN", "https://watchtower.example")
	t.Setenv("WATCHTOWER_ELIGIBILITY_SUBNET", "10.0.0.0/28")
	t.Setenv("WATCHTOWER_ELIGIBILITY_TOKEN_FILE", "/run/secrets/watchtower")
	t.Setenv("ELIGIBILITY_APPS", `[{"name":"reports","origin":"https://reports.example","subnet":"10.0.1.0/28","port":9090,"token_file":"/run/secrets/reports"}]`)
	cfg, err := Load()
	require.NoError(t, err)
	apps, err := cfg.EligibilityListeners()
	require.NoError(t, err)
	require.Equal(t, []EligibilityApp{
		{Name: "reports", Origin: "https://reports.example", Subnet: "10.0.1.0/28", Port: 9090, TokenFile: "/run/secrets/reports"},
		{Name: "watchtower", Origin: "https://watchtower.example", Subnet: "10.0.0.0/28", TokenFile: "/run/secrets/watchtower"},
	}, apps)
	for _, raw := range []string{"null", "[] []", `[{"port":65536}]`, `[{"token":"unexpected"}]`} {
		cfg.EligibilityApps = raw
		_, err := cfg.EligibilityListeners()
		require.Error(t, err)
	}
}
