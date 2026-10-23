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

// HealthcheckAddr returns the address the local health probe should dial. It only needs
// DRAWBRIDGE_LISTEN_ADDR, so the probe works without database credentials.
func HealthcheckAddr() (string, error) {
	return healthcheckAddr(strings.TrimSpace(os.Getenv(envPrefix + "LISTEN_ADDR")))
}

// healthcheckAddr keeps an explicit listen host and maps wildcard hosts to loopback.
func healthcheckAddr(listen string) (string, error) {
	if listen == "" {
		listen = DefaultListenAddr
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("%sLISTEN_ADDR: %w", envPrefix, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}

func missing(key string) error {
	return fmt.Errorf("%s%s is required", envPrefix, key)
}
