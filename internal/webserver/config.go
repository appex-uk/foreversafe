// Package webserver is the local static file server for the web client. It
// serves one directory read-only and holds no vault data, keys or state: the
// crypto runs in the browser, so the server must never need to see any of it.
// The design follows the lws static server: content confined with os.Root,
// no directory listings, no dotfiles, GET and HEAD only.
package webserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Config is the server configuration.
type Config struct {
	// Address to listen on. The default is loopback only.
	Address string
	// Root is the directory of static content to serve.
	Root string
	// AccessLog logs one line per request.
	AccessLog bool
	// LogFormat is text or json.
	LogFormat string
	// Metrics enables the vendor-neutral /metrics endpoint.
	Metrics bool
	// RateLimitPerMinute caps requests per remote IP; zero disables the limit.
	RateLimitPerMinute int
	// AllowRemote permits a non-loopback Address. The vault app is delivered
	// to the browser by this server, so serving it over plain HTTP beyond the
	// local machine lets a network attacker replace the code that handles your
	// secrets: put TLS in front, or use the CLI instead.
	AllowRemote bool
	// AllowedHosts are additional Host header values accepted besides
	// localhost and loopback addresses.
	AllowedHosts []string
	// Ready reports whether write traffic may resume after a restore.
	Ready func() (bool, string)

	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
}

// Default returns the default configuration: loopback, port 8080.
func Default() Config {
	return Config{
		Address:           "127.0.0.1:8080",
		Root:              "web",
		LogFormat:         "text",
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ShutdownTimeout:   5 * time.Second,
	}
}

// IsLoopbackAddress reports whether every interface an address would listen
// on is loopback. A missing host (":8080") listens everywhere and is not.
func IsLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	return isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.IsLoopback()
}

// Validate checks the configuration.
func (c Config) Validate() error {
	var errs []error
	if c.Root == "" {
		errs = append(errs, errors.New("root is required"))
	}
	if _, _, err := net.SplitHostPort(c.Address); err != nil {
		errs = append(errs, fmt.Errorf("address %q: %w", c.Address, err))
	} else if !c.AllowRemote && !IsLoopbackAddress(c.Address) {
		errs = append(errs, fmt.Errorf("address %q is not loopback: the app would be delivered over plain HTTP beyond this machine; "+
			"listen on 127.0.0.1, or pass -allow-remote and put TLS in front", c.Address))
	}
	for _, h := range c.AllowedHosts {
		if h == "" || strings.ContainsAny(h, "/ \t") {
			errs = append(errs, fmt.Errorf("allowed host %q is invalid", h))
		}
	}
	if c.LogFormat != "text" && c.LogFormat != "json" {
		errs = append(errs, errors.New("log format must be text or json"))
	}
	if c.RateLimitPerMinute < 0 {
		errs = append(errs, errors.New("rate limit per minute must not be negative"))
	}
	for name, d := range map[string]time.Duration{
		"read header timeout": c.ReadHeaderTimeout, "read timeout": c.ReadTimeout, "write timeout": c.WriteTimeout,
		"idle timeout": c.IdleTimeout, "shutdown timeout": c.ShutdownTimeout,
	} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive", name))
		}
	}
	return errors.Join(errs...)
}
