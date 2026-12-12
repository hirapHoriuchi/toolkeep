package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

// dummyKey is a valid all-zero encryption key, for tests only.
const dummyKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// required holds the settings without defaults.
var required = map[string]string{
	"DRAWBRIDGE_DATABASE_URL":   "postgres://x",
	"DRAWBRIDGE_CACHE_URL":      "redis://y",
	"DRAWBRIDGE_PUBLIC_URL":     "https://gw.example.com/",
	"DRAWBRIDGE_ENCRYPTION_KEY": dummyKey,
}

func envFrom(m map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := m[k]; ok {
			return v
		}
		return required[k]
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicURL.String() != "https://gw.example.com" {
		t.Errorf("public URL %q, want trailing slash stripped", cfg.PublicURL)
	}
	if cfg.ListenAddr != DefaultListenAddr || cfg.ShutdownTimeout != DefaultShutdownTimeout || cfg.LogLevel != slog.LevelInfo {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadOverrides(t *testing.T) {
	cfg, err := load(envFrom(map[string]string{
		"DRAWBRIDGE_DATABASE_URL":              "postgres://x",
		"DRAWBRIDGE_CACHE_URL":                 "redis://y",
		"DRAWBRIDGE_LISTEN_ADDR":               ":9090",
		"DRAWBRIDGE_SHUTDOWN_TIMEOUT":          "30s",
		"DRAWBRIDGE_LOG_LEVEL":                 "debug",
		"DRAWBRIDGE_UPSTREAMS_FILE":            "/etc/drawbridge/upstreams.json",
		"DRAWBRIDGE_UPSTREAM_REFRESH_INTERVAL": "1m",
		"DRAWBRIDGE_AUDIT_RETENTION_DAYS":      "30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuditRetention != 30*24*time.Hour || cfg.AuditDir != DefaultAuditDir {
		t.Errorf("audit settings not applied: %+v", cfg)
	}
	if cfg.ListenAddr != ":9090" || cfg.ShutdownTimeout != 30*time.Second || cfg.LogLevel != slog.LevelDebug {
		t.Errorf("overrides not applied: %+v", cfg)
	}
	if cfg.UpstreamsFile != "/etc/drawbridge/upstreams.json" || cfg.UpstreamRefresh != time.Minute {
		t.Errorf("upstream settings not applied: %+v", cfg)
	}
}

func TestHealthcheckAddr(t *testing.T) {
	tests := map[string]string{
		"":               "127.0.0.1:8080",
		":9090":          "127.0.0.1:9090",
		"0.0.0.0:8080":   "127.0.0.1:8080",
		"[::]:8080":      "[::1]:8080",
		"[::1]:8080":     "[::1]:8080",
		"10.0.0.5:8080":  "10.0.0.5:8080",
		"localhost:8080": "localhost:8080",
	}
	for listen, want := range tests {
		got, err := healthcheckAddr(listen)
		if err != nil || got != want {
			t.Errorf("healthcheckAddr(%q) = %q, %v; want %q", listen, got, err, want)
		}
	}
	if _, err := healthcheckAddr("no-port"); err == nil {
		t.Error("expected error for address without port")
	}
}

func TestLoadReportsAllErrors(t *testing.T) {
	_, err := load(envFrom(map[string]string{
		"DRAWBRIDGE_DATABASE_URL":              "",
		"DRAWBRIDGE_CACHE_URL":                 "",
		"DRAWBRIDGE_PUBLIC_URL":                "mcp.example.com",
		"DRAWBRIDGE_ENCRYPTION_KEY":            "short",
		"DRAWBRIDGE_SMTP_URL":                  "http://mail.example.com",
		"DRAWBRIDGE_SHUTDOWN_TIMEOUT":          "-1s",
		"DRAWBRIDGE_LOG_LEVEL":                 "loud",
		"DRAWBRIDGE_UPSTREAM_REFRESH_INTERVAL": "often",
	}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"DATABASE_URL", "CACHE_URL", "PUBLIC_URL", "ENCRYPTION_KEY", "SMTP_URL", "SMTP_FROM", "SHUTDOWN_TIMEOUT", "LOG_LEVEL", "UPSTREAM_REFRESH_INTERVAL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestLoadSMTP(t *testing.T) {
	cfg, err := load(envFrom(map[string]string{
		"DRAWBRIDGE_SMTP_URL":  "smtps://user:dummy@mail.example.com:465",
		"DRAWBRIDGE_SMTP_FROM": "drawbridge@example.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPURL.Hostname() != "mail.example.com" || cfg.SMTPFrom != "drawbridge@example.com" {
		t.Errorf("smtp settings %+v", cfg)
	}
}

func TestLoadPersonalTokenMaxDays(t *testing.T) {
	cfg, err := load(envFrom(nil))
	if err != nil || cfg.PersonalTokenMaxAge != DefaultPersonalTokenDays*24*time.Hour {
		t.Errorf("default = %v, %v", cfg.PersonalTokenMaxAge, err)
	}
	for v, want := range map[string]time.Duration{"0": 0, "7": 7 * 24 * time.Hour, "3650": 3650 * 24 * time.Hour} {
		cfg, err := load(envFrom(map[string]string{"DRAWBRIDGE_PERSONAL_TOKEN_MAX_DAYS": v}))
		if err != nil || cfg.PersonalTokenMaxAge != want {
			t.Errorf("%s: %v, %v; want %v", v, cfg.PersonalTokenMaxAge, err, want)
		}
	}
	for _, v := range []string{"-1", "3651", "ninety", "1.5"} {
		if _, err := load(envFrom(map[string]string{"DRAWBRIDGE_PERSONAL_TOKEN_MAX_DAYS": v})); err == nil || !strings.Contains(err.Error(), "PERSONAL_TOKEN_MAX_DAYS") {
			t.Errorf("%s: err = %v", v, err)
		}
	}
}
