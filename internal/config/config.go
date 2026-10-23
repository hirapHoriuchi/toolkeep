// Package config loads gateway settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"
)

const envPrefix = "DRAWBRIDGE_"

// Defaults for optional settings.
const (
	DefaultListenAddr      = ":8080"
	DefaultShutdownTimeout = 15 * time.Second
)

// Config holds all runtime settings.
type Config struct {
	ListenAddr      string        // DRAWBRIDGE_LISTEN_ADDR
	DatabaseURL     string        // DRAWBRIDGE_DATABASE_URL (required)
	CacheURL        string        // DRAWBRIDGE_CACHE_URL (required, redis:// or rediss://)
	ShutdownTimeout time.Duration // DRAWBRIDGE_SHUTDOWN_TIMEOUT
	LogLevel        slog.Level    // DRAWBRIDGE_LOG_LEVEL (debug|info|warn|error)
}

// Load reads the configuration from the process environment.
func Load() (Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (Config, error) {
	get := func(key string) string { return strings.TrimSpace(getenv(envPrefix + key)) }

	cfg := Config{
		ListenAddr:      DefaultListenAddr,
		DatabaseURL:     get("DATABASE_URL"),
		CacheURL:        get("CACHE_URL"),
		ShutdownTimeout: DefaultShutdownTimeout,
		LogLevel:        slog.LevelInfo,
	}

	var errs []error
	if v := get("LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if cfg.DatabaseURL == "" {
		errs = append(errs, missing("DATABASE_URL"))
	}
	if cfg.CacheURL == "" {
		errs = append(errs, missing("CACHE_URL"))
	}
	if v := get("SHUTDOWN_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%sSHUTDOWN_TIMEOUT: want a positive duration like 15s, got %q", envPrefix, v))
		} else {
			cfg.ShutdownTimeout = d
		}
	}
	if v := get("LOG_LEVEL"); v != "" {
		if err := cfg.LogLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Errorf("%sLOG_LEVEL: %w", envPrefix, err))
		}
	}
	return cfg, errors.Join(errs...)
}

// HealthcheckAddr returns the loopback address of the local listener. It only needs
// DRAWBRIDGE_LISTEN_ADDR, so the health probe works without database credentials.
func HealthcheckAddr() (string, error) {
	addr := strings.TrimSpace(os.Getenv(envPrefix + "LISTEN_ADDR"))
	if addr == "" {
		addr = DefaultListenAddr
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%sLISTEN_ADDR: %w", envPrefix, err)
	}
	return net.JoinHostPort("127.0.0.1", port), nil
}

func missing(key string) error {
	return fmt.Errorf("%s%s is required", envPrefix, key)
}
