// Command drawbridge is an MCP gateway with IAM-style access control.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"drawbridge/internal/cache"
	"drawbridge/internal/config"
	"drawbridge/internal/mcpproxy"
	"drawbridge/internal/server"
	"drawbridge/internal/store"
	"drawbridge/internal/upstream"
)

const usage = `usage: drawbridge <command>

commands:
  serve        apply pending migrations, then start the gateway
  migrate      apply pending migrations and exit
  healthcheck  exit 0 if the local gateway answers /healthz (for container health checks)
  version      print the version`

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx)
	case "migrate":
		err = runMigrate(ctx)
	case "healthcheck":
		err = runHealthcheck(ctx)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "drawbridge:", err)
		os.Exit(1)
	}
}

func newLogger(cfg config.Config) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
}

func runServe(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := newLogger(cfg)

	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.Migrate(ctx, logger); err != nil {
		return err
	}

	kv, err := cache.Open(ctx, cfg.CacheURL)
	if err != nil {
		return err
	}
	defer kv.Close()

	var upstreams []upstream.ServerConfig
	if cfg.UpstreamsFile != "" {
		if upstreams, err = upstream.LoadFile(cfg.UpstreamsFile); err != nil {
			return err
		}
	}
	impl := &mcp.Implementation{Name: "drawbridge", Version: version}
	pool := upstream.NewPool(upstreams, impl, logger)
	defer pool.Close()

	gw := mcpproxy.New(mcpproxy.Options{Implementation: impl, Caller: pool, Logger: logger})
	go pool.Run(ctx, cfg.UpstreamRefresh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-pool.Changes():
				gw.SetCatalog(mcpproxy.BuildCatalog(pool.Tools(), logger))
			}
		}
	}()

	srv := server.New(cfg.ListenAddr, logger, version, map[string]server.Checker{
		"database": db,
		"cache":    kv,
	}, gw.Handler())
	return server.Run(ctx, srv, cfg.ShutdownTimeout, logger)
}

func runMigrate(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Migrate(ctx, newLogger(cfg))
}

// healthcheckTimeout bounds the container health probe so a hung server is reported unhealthy.
const healthcheckTimeout = 3 * time.Second

func runHealthcheck(ctx context.Context) error {
	addr, err := config.HealthcheckAddr()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}
