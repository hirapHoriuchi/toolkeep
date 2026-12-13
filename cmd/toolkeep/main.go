// Command toolkeep is an MCP gateway with IAM-style access control.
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

	"github.com/hirapHoriuchi/toolkeep/internal/config"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

const usage = `usage: toolkeep <command> [arguments]

commands:
  serve        apply pending migrations, then start the gateway
  migrate      apply pending migrations and exit
  root         create the root account without the setup page
  users        manage users (run "toolkeep users" for details)
  providers    manage single sign-on identity providers
  access       apply, export and check access rules (groups, tool sets, policies)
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
	case "root":
		err = runRoot(ctx, os.Args[2:])
	case "users":
		err = runUsers(ctx, os.Args[2:])
	case "access":
		err = runAccess(ctx, os.Args[2:])
	case "providers":
		err = runProviders(ctx, os.Args[2:])
	case "healthcheck":
		err = runHealthcheck(ctx)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "toolkeep:", err)
		os.Exit(1)
	}
}

func newLogger(cfg config.Config) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
}

// openStore loads the configuration and opens a migrated database, for CLI commands.
func openStore(ctx context.Context) (config.Config, *store.Store, error) {
	cfg, err := config.Load()
	if err != nil {
		return cfg, nil, err
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return cfg, nil, err
	}
	if err := db.Migrate(ctx, slog.New(slog.DiscardHandler)); err != nil {
		db.Close()
		return cfg, nil, err
	}
	return cfg, db, nil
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
