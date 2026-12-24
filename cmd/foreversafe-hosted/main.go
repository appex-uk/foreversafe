// Command foreversafe-hosted runs the hosted ForeverSafe API with PostgreSQL
// persistence, IdP or session authentication and explicit operator configuration.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/appexuk/foreversafe/api/vaultapi"
	"github.com/appexuk/foreversafe/internal/auth"
	"github.com/appexuk/foreversafe/internal/authz"
	"github.com/appexuk/foreversafe/internal/hosted"
	jwtmiddleware "github.com/auth0/go-jwt-middleware/v2"
	"github.com/jackc/pgx/v5"
)

type Config struct {
	Address          string
	PostgresDSN      string
	AuthDir          string
	Issuer           string
	Audience         string
	JWKSURL          string
	IdleTimeout      time.Duration
	AbsoluteLifetime time.Duration
	ShutdownTimeout  time.Duration
}

func (c Config) Validate() error {
	required := []struct {
		name  string
		value string
	}{
		{"address", c.Address},
		{"postgres DSN", c.PostgresDSN},
		{"auth directory", c.AuthDir},
		{"issuer", c.Issuer},
		{"audience", c.Audience},
		{"JWKS URL", c.JWKSURL},
	}
	for _, item := range required {
		if strings.TrimSpace(item.value) == "" {
			return fmt.Errorf("%s is required", item.name)
		}
	}
	if c.IdleTimeout <= 0 {
		return errors.New("idle timeout must be positive")
	}
	if c.AbsoluteLifetime <= 0 {
		return errors.New("absolute lifetime must be positive")
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("shutdown timeout must be positive")
	}
	for _, item := range []struct {
		name string
		raw  string
	}{
		{"issuer", c.Issuer},
		{"JWKS URL", c.JWKSURL},
	} {
		parsed, err := url.Parse(item.raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("%s must be an HTTPS URL", item.name)
		}
	}
	if _, err := pgx.ParseConfig(c.PostgresDSN); err != nil {
		return fmt.Errorf("postgres DSN is invalid: %w", err)
	}
	return nil
}

func envDuration(name string, current time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return current
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0
	}
	return value
}

func ConfigFromEnvironment(current Config) Config {
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_ADDRESS")); value != "" {
		current.Address = value
	}
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_POSTGRES_DSN")); value != "" {
		current.PostgresDSN = value
	}
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_AUTH_DIR")); value != "" {
		current.AuthDir = value
	}
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_ISSUER")); value != "" {
		current.Issuer = value
	}
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_AUDIENCE")); value != "" {
		current.Audience = value
	}
	if value := strings.TrimSpace(os.Getenv("FOREVERSAFE_HOSTED_JWKS_URL")); value != "" {
		current.JWKSURL = value
	}
	current.IdleTimeout = envDuration("FOREVERSAFE_HOSTED_IDLE_SESSION", current.IdleTimeout)
	current.AbsoluteLifetime = envDuration("FOREVERSAFE_HOSTED_ABSOLUTE_SESSION", current.AbsoluteLifetime)
	current.ShutdownTimeout = envDuration("FOREVERSAFE_HOSTED_SHUTDOWN_TIMEOUT", current.ShutdownTimeout)
	return current
}

func ensureSecureAuthDir(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("auth directory is required")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("auth directory must be a real directory")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return nil
}

func BootstrapAdmin(authDir, accountID, issuer, subject string) error {
	return BootstrapAdminForVault(authDir, accountID, issuer, subject, "")
}

func BootstrapAdminForVault(authDir, accountID, issuer, subject, vaultID string) error {
	if strings.TrimSpace(accountID) == "" {
		return errors.New("bootstrap account ID is required")
	}
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return errors.New("bootstrap issuer and subject are required")
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return errors.New("bootstrap issuer must be an HTTPS URL")
	}
	if err := ensureSecureAuthDir(authDir); err != nil {
		return fmt.Errorf("prepare auth directory: %w", err)
	}

	accounts := auth.NewMemoryStore()
	accountsPath := filepath.Join(authDir, "accounts.json")
	if err := accounts.Load(accountsPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("load accounts: %w", err)
	}
	if existing, err := accounts.Get(accountID); err == nil {
		if existing.AuthMethod.Type != auth.AuthMethodIDP ||
			existing.AuthMethod.Issuer != issuer ||
			existing.AuthMethod.Subject != subject {
			return errors.New("account ID already exists with a different identity")
		}
	} else if !errors.Is(err, auth.ErrAccountNotFound) {
		return err
	}
	now := time.Now().UTC()
	accounts.Put(&auth.Account{
		ID:    accountID,
		State: auth.AccountActive,
		AuthMethod: auth.AuthMethod{
			Type:    auth.AuthMethodIDP,
			Issuer:  issuer,
			Subject: subject,
		},
		CreatedAt: now,
		StateAt:   now,
	})
	if err := accounts.Save(accountsPath); err != nil {
		return fmt.Errorf("save accounts: %w", err)
	}

	policyPath := filepath.Join(authDir, "authorization.json")
	policy := authz.NewStore()
	if err := policy.Load(policyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("load authorization state: %w", err)
	}
	policy.SetAccountDirectory(accountID, subject, subject)
	policy.SetAccount(accountID, authz.AccountActive)
	if vaultID != "" {
		decoded, err := hex.DecodeString(vaultID)
		if err != nil || len(decoded) != 16 {
			return errors.New("bootstrap vault ID must be 32 hexadecimal characters")
		}
		policy.CreateVault(strings.ToLower(vaultID), accountID)
	}
	if err := policy.Save(policyPath); err != nil {
		return fmt.Errorf("save authorization state: %w", err)
	}
	return nil
}

func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"type":"about:blank","title":%q,"status":%d,"code":%q,"detail":%q}`, http.StatusText(status), status, code, detail)
}

func productionAuthMiddleware(accounts *auth.MemoryStore, sessions *auth.SessionManager, jwt *jwtmiddleware.JWTMiddleware, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Foreversafe-Account")
		r.Header.Del("X-Foreversafe-Step-Up")

		if cookie, err := r.Cookie("__Host-fs_session"); err == nil {
			session, account, err := sessions.ResolveSession(r.Context(), cookie.Value, time.Now())
			if err != nil || account == nil {
				problem(w, http.StatusUnauthorized, "unauthenticated", "no valid session")
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if r.Header.Get("Csrf-Token") == "" || r.Header.Get("Csrf-Token") != session.CSRF {
					problem(w, http.StatusForbidden, "csrf_invalid", "a valid CSRF token is required")
					return
				}
			}
			r = r.WithContext(vaultapi.WithAccount(r.Context(), account.ID))
			recent := time.Since(session.LastAuth) <= 5*time.Minute
			r = r.WithContext(vaultapi.WithStepUp(r.Context(), recent))
			next.ServeHTTP(w, r)
			return
		}

		if jwt != nil && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			jwt.CheckJWT(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				identity, _, ok := auth.IdentityFromContext(r.Context())
				if !ok {
					problem(w, http.StatusUnauthorized, "unauthenticated", "authentication identity is unavailable")
					return
				}
				account, ok := accounts.ResolveIdentity(identity)
				if !ok {
					problem(w, http.StatusUnauthorized, "unauthenticated", "identity is not bound to an active account")
					return
				}
				r = r.WithContext(vaultapi.WithAccount(r.Context(), account.ID))
				next.ServeHTTP(w, r)
			})).ServeHTTP(w, r)
			return
		}

		problem(w, http.StatusUnauthorized, "unauthenticated", "authentication is required")
	})
}

func syncAuthorization(accounts *auth.MemoryStore, policy *authz.Store) {
	for _, account := range accounts.List() {
		state := authz.AccountState(account.State)
		policy.SetAccount(account.ID, state)
		if account.AuthMethod.Type == auth.AuthMethodIDP {
			policy.SetAccountDirectory(account.ID, account.AuthMethod.Subject, account.AuthMethod.Subject)
		}
	}
}

func runBootstrapAdmin(args []string) error {
	flags := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	authDir := flags.String("auth-dir", "", "directory for account and authorization state")
	accountID := flags.String("account-id", "", "stable internal account ID")
	issuer := flags.String("issuer", "", "exact HTTPS issuer URL")
	subject := flags.String("subject", "", "immutable IdP subject")
	vaultID := flags.String("vault-id", "", "optional 32-character vault ID to bind to the account")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("bootstrap-admin accepts no positional arguments")
	}
	if err := BootstrapAdminForVault(*authDir, *accountID, *issuer, *subject, *vaultID); err != nil {
		return err
	}
	fmt.Printf("bootstrapped active account %s\n", *accountID)
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "bootstrap-admin" {
		if err := runBootstrapAdmin(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		return
	}
	cfg := Config{
		Address:          "127.0.0.1:8080",
		IdleTimeout:      30 * time.Minute,
		AbsoluteLifetime: 12 * time.Hour,
		ShutdownTimeout:  10 * time.Second,
	}
	cfg = ConfigFromEnvironment(cfg)
	flag.StringVar(&cfg.Address, "addr", cfg.Address, "hosted API listen address")
	flag.StringVar(&cfg.PostgresDSN, "postgres-dsn", cfg.PostgresDSN, "PostgreSQL connection string")
	flag.StringVar(&cfg.AuthDir, "auth-dir", cfg.AuthDir, "directory for account, session and authorization state")
	flag.StringVar(&cfg.Issuer, "issuer", cfg.Issuer, "allowed JWT issuer")
	flag.StringVar(&cfg.Audience, "audience", cfg.Audience, "allowed JWT audience")
	flag.StringVar(&cfg.JWKSURL, "jwks-url", cfg.JWKSURL, "JWKS endpoint URL")
	flag.DurationVar(&cfg.IdleTimeout, "idle-session", cfg.IdleTimeout, "idle session lifetime")
	flag.DurationVar(&cfg.AbsoluteLifetime, "absolute-session", cfg.AbsoluteLifetime, "absolute session lifetime")
	flag.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", cfg.ShutdownTimeout, "graceful shutdown timeout")
	flag.Parse()
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(cfg, log); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(cfg Config, log *slog.Logger) error {
	if err := ensureSecureAuthDir(cfg.AuthDir); err != nil {
		return fmt.Errorf("create auth directory: %w", err)
	}

	store, err := hosted.OpenPostgres(cfg.PostgresDSN)
	if err != nil {
		return fmt.Errorf("open PostgreSQL: %w", err)
	}
	defer store.Close()
	if err := store.Migrate(context.Background()); err != nil {
		return fmt.Errorf("migrate PostgreSQL: %w", err)
	}

	policy := authz.NewStore()
	policyPath := cfg.AuthDir + "/authorization.json"
	if data, statErr := os.Stat(policyPath); statErr == nil && data.Mode().IsRegular() {
		if err := policy.Load(policyPath); err != nil {
			return fmt.Errorf("load authorization state: %w", err)
		}
	} else if statErr != nil && !os.IsNotExist(statErr) {
		return fmt.Errorf("inspect authorization state: %w", statErr)
	}
	store.SetAuthorization(policy)

	accounts := auth.NewMemoryStore()
	sessions := auth.NewSessionManager(accounts, cfg.IdleTimeout, cfg.AbsoluteLifetime)
	authHTTP := auth.NewHTTPServer(accounts, sessions, time.Now())
	if err := authHTTP.EnablePersistence(cfg.AuthDir); err != nil {
		return fmt.Errorf("load authentication state: %w", err)
	}
	syncAuthorization(accounts, policy)

	jwt, err := auth.NewJWTMiddleware(auth.JWTConfig{
		Issuer: cfg.Issuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
		ClockSkew: time.Minute,
	})
	if err != nil {
		return fmt.Errorf("configure JWT authentication: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/v1/auth/", authHTTP)
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	mux.HandleFunc("/live", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		readOnly, reason, err := store.RecoveryStatus(r.Context())
		if err != nil || readOnly {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			if err != nil {
				_, _ = w.Write([]byte(`{"status":"DOWN","reason":"storage unavailable"}`))
			} else {
				_, _ = fmt.Fprintf(w, `{"status":"DOWN","reason":%q}`, reason)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})

	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/live" || r.URL.Path == "/ready" ||
			strings.HasPrefix(r.URL.Path, "/api/v1/auth/") {
			mux.ServeHTTP(w, r)
			return
		}
		productionAuthMiddleware(accounts, sessions, jwt, mux).ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Address, err)
	}
	server := &http.Server{
		Addr: cfg.Address, Handler: apiHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Info("hosted service listening", "address", cfg.Address)

	errc := make(chan error, 1)
	go func() { errc <- server.Serve(ln) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-signals:
		ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		<-errc
	}
	if err := policy.Save(policyPath); err != nil {
		log.Error("failed to persist authorization state", "error", err)
	}
	return nil
}
