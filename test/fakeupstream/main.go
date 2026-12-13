// Command fakeupstream runs the test MCP server on :9000/mcp for the development stack.
// "fakeupstream healthcheck" probes a running instance, for container health checks.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/testutil/fakeupstream"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:9000/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", fakeupstream.Handler(os.Getenv("FAKE_UPSTREAM_TOKEN")))
	// Per-user endpoints and their fake authorization server; the issuer is the URL the
	// gateway reaches this server at.
	issuer := os.Getenv("FAKE_UPSTREAM_ISSUER")
	if issuer == "" {
		issuer = "http://fakeupstream:9000"
	}
	mux.Handle("/", fakeupstream.NewProtected(issuer).Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Addr: ":9000", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
