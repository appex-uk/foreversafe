package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/auth"
	"github.com/appexuk/foreversafe/internal/authz"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{name: "valid", cfg: Config{Address: "127.0.0.1:8081", PostgresDSN: "postgres://example", AuthDir: "/tmp/foreversafe-auth", Issuer: "https://issuer.example", Audience: "foreversafe-api", JWKSURL: "https://issuer.example/.well-known/jwks.json", IdleTimeout: 30 * time.Minute, AbsoluteLifetime: time.Hour, ShutdownTimeout: 10 * time.Second}, ok: true},
		{name: "missing address", cfg: Config{PostgresDSN: "postgres://example", AuthDir: "/tmp/foreversafe-auth", Issuer: "https://issuer.example", Audience: "foreversafe-api", JWKSURL: "https://issuer.example/.well-known/jwks.json"}},
		{name: "missing postgres", cfg: Config{Address: "127.0.0.1:8081", AuthDir: "/tmp/foreversafe-auth", Issuer: "https://issuer.example", Audience: "foreversafe-api", JWKSURL: "https://issuer.example/.well-known/jwks.json"}},
		{name: "missing auth dir", cfg: Config{Address: "127.0.0.1:8081", PostgresDSN: "postgres://example", Issuer: "https://issuer.example", Audience: "foreversafe-api", JWKSURL: "https://issuer.example/.well-known/jwks.json"}},
		{name: "missing issuer", cfg: Config{Address: "127.0.0.1:8081", PostgresDSN: "postgres://example", AuthDir: "/tmp/foreversafe-auth", Audience: "foreversafe-api", JWKSURL: "https://issuer.example/.well-known/jwks.json"}},
		{name: "missing audience", cfg: Config{Address: "127.0.0.1:8081", PostgresDSN: "postgres://example", AuthDir: "/tmp/foreversafe-auth", Issuer: "https://issuer.example", JWKSURL: "https://issuer.example/.well-known/jwks.json"}},
		{name: "missing jwks", cfg: Config{Address: "127.0.0.1:8081", PostgresDSN: "postgres://example", AuthDir: "/tmp/foreversafe-auth", Issuer: "https://issuer.example", Audience: "foreversafe-api"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if tt.ok && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("Validate() unexpectedly succeeded")
			}
		})
	}
}

func TestProductionAccountMiddlewareRejectsUnboundHeader(t *testing.T) {
	t.Parallel()
	accountStore := auth.NewMemoryStore()
	sessions := auth.NewSessionManager(accountStore, 30*time.Minute, time.Hour)
	handler := productionAuthMiddleware(accountStore, sessions, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults", nil)
	req.Header.Set("X-Foreversafe-Account", "owner")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", resp.Code, http.StatusUnauthorized)
	}
}

func TestConfigFromEnvironment(t *testing.T) {
	keys := []string{
		"FOREVERSAFE_HOSTED_ADDRESS",
		"FOREVERSAFE_HOSTED_POSTGRES_DSN",
		"FOREVERSAFE_HOSTED_AUTH_DIR",
		"FOREVERSAFE_HOSTED_ISSUER",
		"FOREVERSAFE_HOSTED_AUDIENCE",
		"FOREVERSAFE_HOSTED_JWKS_URL",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	t.Setenv("FOREVERSAFE_HOSTED_ADDRESS", "127.0.0.1:8181")
	t.Setenv("FOREVERSAFE_HOSTED_POSTGRES_DSN", "postgres://example.invalid/foreversafe")
	t.Setenv("FOREVERSAFE_HOSTED_AUTH_DIR", "/tmp/foreversafe-hosted-env")
	t.Setenv("FOREVERSAFE_HOSTED_ISSUER", "https://issuer.example")
	t.Setenv("FOREVERSAFE_HOSTED_AUDIENCE", "foreversafe-api")
	t.Setenv("FOREVERSAFE_HOSTED_JWKS_URL", "https://issuer.example/jwks")

	cfg := ConfigFromEnvironment(Config{
		IdleTimeout:      30 * time.Minute,
		AbsoluteLifetime: time.Hour,
		ShutdownTimeout:  10 * time.Second,
	})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("environment config invalid: %v", err)
	}
	if cfg.Address != "127.0.0.1:8181" || cfg.PostgresDSN == "" || cfg.AuthDir == "" {
		t.Fatalf("environment config not applied: %+v", cfg)
	}
}

func TestBootstrapAdminPersistsIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := BootstrapAdmin(dir, "admin-1", "https://issuer.example", "subject-1"); err != nil {
		t.Fatal(err)
	}

	store := auth.NewMemoryStore()
	if err := store.Load(filepath.Join(dir, "accounts.json")); err != nil {
		t.Fatal(err)
	}
	account, err := store.Get("admin-1")
	if err != nil {
		t.Fatal(err)
	}
	if account.State != auth.AccountActive ||
		account.AuthMethod.Type != auth.AuthMethodIDP ||
		account.AuthMethod.Issuer != "https://issuer.example" ||
		account.AuthMethod.Subject != "subject-1" {
		t.Fatalf("bootstrapped account = %+v", account)
	}
	info, err := os.Stat(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("accounts permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestBootstrapAdminPersistsVaultOwnership(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := BootstrapAdminForVault(dir, "admin-1", "https://issuer.example", "subject-1", "01010101010101010101010101010101"); err != nil {
		t.Fatal(err)
	}

	policy := authz.NewStore()
	if err := policy.Load(filepath.Join(dir, "authorization.json")); err != nil {
		t.Fatal(err)
	}
	decision := policy.Authorize(
		"admin-1",
		authz.Target{Kind: authz.Vault, VaultID: "01010101010101010101010101010101", ObjectKind: authz.Root},
		authz.PermissionRootCommit,
	)
	if decision.Status != authz.StatusAllow {
		t.Fatalf("vault ownership decision = %+v", decision)
	}
}
