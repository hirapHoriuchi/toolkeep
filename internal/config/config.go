// Package config loads gateway settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"drawbridge/internal/secret"
)

const envPrefix = "DRAWBRIDGE_"

// Defaults for optional settings.
const (
	DefaultListenAddr      = ":8080"
	DefaultShutdownTimeout = 15 * time.Second
	DefaultUpstreamRefresh = 5 * time.Minute
	DefaultAuditRetention  = 365 // days
	DefaultAuditDir        = "/var/lib/drawbridge/audit"
	// DefaultPersonalTokenDays is the longest a personal access token may live.
	DefaultPersonalTokenDays = 90
	// maxPersonalTokenDays bounds the setting, so a typo cannot make tokens live forever.
	maxPersonalTokenDays = 3650
)

// Config holds all runtime settings.
type Config struct {
	ListenAddr      string        // DRAWBRIDGE_LISTEN_ADDR
	DatabaseURL     string        // DRAWBRIDGE_DATABASE_URL (required)
	CacheURL        string        // DRAWBRIDGE_CACHE_URL (required, redis:// or rediss://)
	ShutdownTimeout time.Duration // DRAWBRIDGE_SHUTDOWN_TIMEOUT
	LogLevel        slog.Level    // DRAWBRIDGE_LOG_LEVEL (debug|info|warn|error)
	UpstreamsFile   string        // DRAWBRIDGE_UPSTREAMS_FILE (optional JSON file of upstream servers)
	SkillsDir       string        // DRAWBRIDGE_SKILLS_DIR (optional directory of Agent Skills)
	UpstreamRefresh time.Duration // DRAWBRIDGE_UPSTREAM_REFRESH_INTERVAL
	// PublicURL is how users and MCP clients reach the gateway, e.g. https://mcp.example.com.
	// It is the OAuth issuer and the base of every redirect (DRAWBRIDGE_PUBLIC_URL, required).
	PublicURL *url.URL
	// EncryptionKey seals secrets stored in the database (DRAWBRIDGE_ENCRYPTION_KEY,
	// required, 32 random bytes in base64).
	EncryptionKey []byte
	// SMTPURL sends e-mail, e.g. smtp://user:pass@mail.example.com:587 (DRAWBRIDGE_SMTP_URL).
	// smtps:// uses implicit TLS; smtp:// requires STARTTLS unless the host is local.
	SMTPURL  *url.URL
	SMTPFrom string // DRAWBRIDGE_SMTP_FROM, the sender address
	// AuditRetention is how long audit events stay in the database before they are moved
	// to compressed files in AuditDir (DRAWBRIDGE_AUDIT_RETENTION_DAYS, DRAWBRIDGE_AUDIT_DIR).
	AuditRetention time.Duration
	AuditDir       string
	// PersonalTokenMaxAge is the longest lifetime users may give a personal access token,
	// for MCP clients that cannot sign in with OAuth; zero turns personal tokens off
	// (DRAWBRIDGE_PERSONAL_TOKEN_MAX_DAYS).
	PersonalTokenMaxAge time.Duration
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
		UpstreamsFile:   get("UPSTREAMS_FILE"),
		SkillsDir:       get("SKILLS_DIR"),
		UpstreamRefresh: DefaultUpstreamRefresh,
		SMTPFrom:        get("SMTP_FROM"),
		AuditRetention:  DefaultAuditRetention * 24 * time.Hour,
		AuditDir:        DefaultAuditDir,

		PersonalTokenMaxAge: DefaultPersonalTokenDays * 24 * time.Hour,
	}
	if v := get("AUDIT_DIR"); v != "" {
		cfg.AuditDir = v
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
	durations := []struct {
		key string
		dst *time.Duration
	}{
		{"SHUTDOWN_TIMEOUT", &cfg.ShutdownTimeout},
		{"UPSTREAM_REFRESH_INTERVAL", &cfg.UpstreamRefresh},
	}
	if v := get("AUDIT_RETENTION_DAYS"); v != "" {
		if days, err := strconv.Atoi(v); err != nil || days <= 0 {
			errs = append(errs, fmt.Errorf("%sAUDIT_RETENTION_DAYS: want a positive number of days, got %q", envPrefix, v))
		} else {
			cfg.AuditRetention = time.Duration(days) * 24 * time.Hour
		}
	}
	if v := get("PERSONAL_TOKEN_MAX_DAYS"); v != "" {
		if days, err := strconv.Atoi(v); err != nil || days < 0 || days > maxPersonalTokenDays {
			errs = append(errs, fmt.Errorf("%sPERSONAL_TOKEN_MAX_DAYS: want 0 (off) to %d days, got %q", envPrefix, maxPersonalTokenDays, v))
		} else {
			cfg.PersonalTokenMaxAge = time.Duration(days) * 24 * time.Hour
		}
	}
	for _, d := range durations {
		v := get(d.key)
		if v == "" {
			continue
		}
		parsed, err := time.ParseDuration(v)
		if err != nil || parsed <= 0 {
			errs = append(errs, fmt.Errorf("%s%s: want a positive duration like 15s, got %q", envPrefix, d.key, v))
			continue
		}
		*d.dst = parsed
	}
	if v := get("PUBLIC_URL"); v == "" {
		errs = append(errs, missing("PUBLIC_URL"))
	} else if u, err := parsePublicURL(v); err != nil {
		errs = append(errs, fmt.Errorf("%sPUBLIC_URL: %w", envPrefix, err))
	} else {
		cfg.PublicURL = u
	}
	if v := get("ENCRYPTION_KEY"); v == "" {
		errs = append(errs, missing("ENCRYPTION_KEY"))
	} else if key, err := secret.ParseKey(v); err != nil {
		errs = append(errs, fmt.Errorf("%sENCRYPTION_KEY: %w", envPrefix, err))
	} else {
		cfg.EncryptionKey = key
	}
	if v := get("SMTP_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
			errs = append(errs, fmt.Errorf("%sSMTP_URL: want smtp://host:port or smtps://host:port", envPrefix))
		} else {
			cfg.SMTPURL = u
		}
		if cfg.SMTPFrom == "" {
			errs = append(errs, fmt.Errorf("%sSMTP_FROM is required when %sSMTP_URL is set", envPrefix, envPrefix))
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

// parsePublicURL accepts an absolute http(s) URL without query or fragment and strips
// any trailing slash, so paths can be appended directly.
func parsePublicURL(v string) (*url.URL, error) {
	u, err := url.Parse(v)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("want an absolute URL like https://mcp.example.com")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

func missing(key string) error {
	return fmt.Errorf("%s%s is required", envPrefix, key)
}
