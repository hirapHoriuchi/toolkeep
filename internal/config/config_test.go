package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(envFrom(map[string]string{
		"DRAWBRIDGE_DATABASE_URL": "postgres://x",
		"DRAWBRIDGE_CACHE_URL":    "redis://y",
	}))
	if err != nil {
		t.Fatal(err)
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
	}))
	if err != nil {
		t.Fatal(err)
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
		"DRAWBRIDGE_SHUTDOWN_TIMEOUT":          "-1s",
		"DRAWBRIDGE_LOG_LEVEL":                 "loud",
		"DRAWBRIDGE_UPSTREAM_REFRESH_INTERVAL": "often",
	}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"DATABASE_URL", "CACHE_URL", "SHUTDOWN_TIMEOUT", "LOG_LEVEL", "UPSTREAM_REFRESH_INTERVAL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}
