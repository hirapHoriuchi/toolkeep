// Package server wires the HTTP endpoints of the gateway.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// Timeouts for the HTTP server. Write timeout is intentionally unset: MCP responses
// may stream for as long as an upstream tool runs.
const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	readyCheckTimeout = 2 * time.Second
)

// MCPPath is where the gateway serves MCP.
const MCPPath = "/mcp"

// Checker is a dependency whose health /readyz reports.
type Checker interface {
	Check(ctx context.Context) error
}

// Health registers /healthz (the process is up) and /readyz (dependencies answer).
func Health(mux *http.ServeMux, logger *slog.Logger, version string, checks map[string]Checker) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
	})
	mux.HandleFunc("GET /readyz", readyHandler(logger, checks))
}

// New builds the HTTP server.
func New(addr string, logger *slog.Logger, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// CrossOrigin rejects cross-site form posts (CSRF) using the browser's Sec-Fetch-Site
// and Origin headers. bypass lists endpoints for non-browser clients, which carry no
// cookies and are therefore not exposed to CSRF.
func CrossOrigin(h http.Handler, bypass ...string) http.Handler {
	cop := http.NewCrossOriginProtection()
	for _, p := range bypass {
		cop.AddInsecureBypassPattern(p)
	}
	return cop.Handler(h)
}

// readyHandler returns 200 only when every dependency answers; the body lists each one.
func readyHandler(logger *slog.Logger, checks map[string]Checker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyCheckTimeout)
		defer cancel()

		status := http.StatusOK
		result := make(map[string]string, len(checks))
		for name, c := range checks {
			if err := c.Check(ctx); err != nil {
				logger.Warn("readiness check failed", "dependency", name, "err", err)
				result[name] = "unavailable"
				status = http.StatusServiceUnavailable
				continue
			}
			result[name] = "ok"
		}
		writeJSON(w, status, result)
	}
}

// Run serves until ctx is cancelled, then shuts down gracefully.
func Run(ctx context.Context, srv *http.Server, shutdownTimeout time.Duration, logger *slog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", srv.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
