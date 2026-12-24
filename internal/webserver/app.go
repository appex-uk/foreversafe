package webserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
)

// App is the running server.
type App struct {
	cfg    Config
	root   *os.Root
	server *http.Server
	log    *slog.Logger
}

// New validates cfg, opens the content root and builds the handler chain:
// access log, Host check, security headers, then static files.
func New(cfg Config, log *slog.Logger) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return nil, fmt.Errorf("open content root: %w", err)
	}

	allowed := map[string]bool{}
	for _, h := range cfg.AllowedHosts {
		allowed[strings.ToLower(h)] = true
	}
	var h http.Handler = newStatic(root)
	h = withHealthEndpoints(h, cfg.Ready)
	h = withSecurityHeaders(h)
	if cfg.Metrics {
		h = (&genericMetrics{}).middleware(h)
	}
	h = withRateLimit(cfg.RateLimitPerMinute, h)
	// A remote deployment that listed no hosts cannot know its own names.
	h = withHostCheck(allowed, cfg.AllowRemote && len(allowed) == 0, h)
	h = withTraceID(h)
	if cfg.AccessLog {
		h = withAccessLog(log, h)
	}

	return &App{
		cfg: cfg, root: root, log: log,
		server: &http.Server{
			Handler:           h,
			ReadHeaderTimeout: cfg.ReadHeaderTimeout,
			ReadTimeout:       cfg.ReadTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			IdleTimeout:       cfg.IdleTimeout,
			MaxHeaderBytes:    16 << 10,
		},
	}, nil
}

// Handler returns the root handler, for tests.
func (a *App) Handler() http.Handler { return a.server.Handler }

// Manifest hashes the files being served.
func (a *App) Manifest() ([]FileHash, error) { return Manifest(a.root) }

// Listen opens the configured address.
func (a *App) Listen() (net.Listener, error) { return net.Listen("tcp", a.cfg.Address) }

// Serve serves on ln until Stop is called; it returns nil after a clean stop.
func (a *App) Serve(ln net.Listener) error {
	if err := a.server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Stop shuts the server down gracefully and closes the content root.
func (a *App) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
	defer cancel()
	return errors.Join(a.server.Shutdown(ctx), a.root.Close())
}
