// Command fakeoidc runs the test identity provider on :9100 for the development stack.
// FAKE_OIDC_ISSUER is the URL it is reached at; the client ID and secret are dummies.
// "fakeoidc healthcheck" probes a running instance, for container health checks.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/testutil/fakeoidc"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:9100/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	p, err := fakeoidc.New(os.Getenv("FAKE_OIDC_ISSUER"), os.Getenv("FAKE_OIDC_CLIENT_ID"), os.Getenv("FAKE_OIDC_CLIENT_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: ":9100", Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
