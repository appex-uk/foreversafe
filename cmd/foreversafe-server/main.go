// Command foreversafe-server serves the ForeverSafe web client from a local
// directory. It is a static file server only: it stores nothing, accepts no
// uploads and never sees a secret.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/appexuk/foreversafe/internal/webserver"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	cfg := webserver.Default()
	flag.StringVar(&cfg.Address, "addr", cfg.Address, "address to listen on (loopback unless -allow-remote)")
	flag.StringVar(&cfg.Root, "root", cfg.Root, "directory of static content to serve")
	flag.BoolVar(&cfg.AccessLog, "access-log", false, "log one line per request")
	flag.StringVar(&cfg.LogFormat, "log-format", cfg.LogFormat, "access log format: text or json")
	flag.BoolVar(&cfg.Metrics, "metrics", false, "serve generic /metrics text endpoint")
	flag.IntVar(&cfg.RateLimitPerMinute, "rate-limit-per-minute", cfg.RateLimitPerMinute, "generic per-IP request limit; zero disables")
	flag.BoolVar(&cfg.AllowRemote, "allow-remote", false,
		"allow a non-loopback address; the app is then delivered over plain HTTP unless TLS is put in front")
	var hosts listFlag
	flag.Var(&hosts, "allow-host", "extra Host header to accept (repeatable)")
	flag.Parse()
	cfg.AllowedHosts = hosts

	var log *slog.Logger
	if cfg.LogFormat == "json" {
		log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	} else {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if err := run(cfg, log); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(cfg webserver.Config, log *slog.Logger) error {
	app, err := webserver.New(cfg, log)
	if err != nil {
		return err
	}
	ln, err := app.Listen()
	if err != nil {
		app.Stop()
		return err
	}
	manifest, err := app.Manifest()
	if err != nil {
		app.Stop()
		return err
	}
	for _, f := range manifest {
		log.Info("serving file", "path", f.Path, "bytes", f.Size, "sha256", f.SHA256)
	}
	if cfg.AllowRemote && !webserver.IsLoopbackAddress(cfg.Address) {
		log.Warn("serving beyond this machine over plain HTTP: anyone on the network path can replace the app; use TLS or the CLI")
	}
	log.Info("listening", "url", "http://"+ln.Addr().String()+"/", "root", cfg.Root)

	errc := make(chan error, 1)
	go func() { errc <- app.Serve(ln) }()
	if err := webserver.WaitForShutdown(errc, app.Stop); err != nil {
		return err
	}
	log.Info("stopped")
	return nil
}
