// Command load opens many concurrent MCP sessions and measures tool-call latency through
// the gateway and directly against the upstream; the difference is the gateway overhead.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/testutil/oauthflow"
)

type authTransport struct {
	base   http.RoundTripper
	header string
}

func (a authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if a.header == "" {
		return a.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", a.header)
	return a.base.RoundTrip(r)
}

func main() {
	gateway := flag.String("gateway", "", "gateway MCP endpoint")
	direct := flag.String("direct", "", "upstream MCP endpoint for the baseline (optional)")
	tool := flag.String("tool", "echo", "upstream tool name; the gateway name is fake__<tool>")
	sessions := flag.Int("sessions", 1000, "concurrent sessions")
	calls := flag.Int("calls", 20, "tool calls per session")
	email := flag.String("email", "user@example.com", "user to sign in as through the fake identity provider")
	flag.DurationVar(&interval, "interval", 0, "pause between a session's calls (0 = call back-to-back to find peak throughput)")
	flag.Parse()
	if *gateway == "" {
		log.Fatal("-gateway is required")
	}

	base := &http.Transport{MaxIdleConns: 0, MaxIdleConnsPerHost: *sessions * 2, IdleConnTimeout: time.Minute}

	var directRes result
	if *direct != "" {
		client := &http.Client{Transport: authTransport{base, os.Getenv("FAKE_UPSTREAM_AUTH")}}
		directRes = run("direct", *direct, *tool, client, *sessions, *calls)
	}
	token, err := signIn(*gateway, *email)
	if err != nil {
		log.Fatalf("signing in: %v", err)
	}
	gwRes := run("gateway", *gateway, "fake__"+*tool, &http.Client{Transport: authTransport{base, "Bearer " + token}}, *sessions, *calls)

	if *direct != "" {
		fmt.Printf("\ngateway overhead: p50 %v  p95 %v  p99 %v\n",
			gwRes.p(50)-directRes.p(50), gwRes.p(95)-directRes.p(95), gwRes.p(99)-directRes.p(99))
	}
	if gwRes.errors > 0 {
		os.Exit(1)
	}
}

// interval paces each session; sessions start at random offsets within it so the
// aggregate load is steady rather than bursty.
var interval time.Duration

// signIn completes the OAuth flow once; every load session then shares the token.
func signIn(endpoint, email string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	h, err := oauthflow.Handler(email)
	if err != nil {
		return "", err
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "toolkeep-load", Version: "test"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, OAuthHandler: h}, nil)
	if err != nil {
		return "", err
	}
	cs.Close()
	ts, err := h.TokenSource(ctx)
	if err != nil {
		return "", err
	}
	tok, err := ts.Token()
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

type result struct {
	latencies []time.Duration
	errors    int
}

func (r result) p(pct int) time.Duration {
	if len(r.latencies) == 0 {
		return 0
	}
	return r.latencies[(len(r.latencies)-1)*pct/100]
}

func run(label, endpoint, tool string, httpClient *http.Client, sessions, calls int) result {
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "toolkeep-load", Version: "test"}, nil)

	// Open every session first, so the calls below run with all sessions live at once.
	css := make([]*mcp.ClientSession, sessions)
	var wg sync.WaitGroup
	var mu sync.Mutex
	res := result{}
	start := time.Now()
	for i := range sessions {
		wg.Go(func() {
			cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient}, nil)
			if err != nil {
				mu.Lock()
				res.errors++
				mu.Unlock()
				return
			}
			css[i] = cs
		})
	}
	wg.Wait()
	connected := time.Since(start)

	start = time.Now()
	for _, cs := range css {
		if cs == nil {
			continue
		}
		wg.Go(func() {
			local := make([]time.Duration, 0, calls)
			errs := 0
			if interval > 0 {
				time.Sleep(rand.N(interval))
			}
			for i := range calls {
				if i > 0 && interval > 0 {
					time.Sleep(interval)
				}
				t0 := time.Now()
				r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"text": "x"}})
				if err != nil || r.IsError {
					errs++
					continue
				}
				local = append(local, time.Since(t0))
			}
			mu.Lock()
			res.latencies = append(res.latencies, local...)
			res.errors += errs
			mu.Unlock()
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	for _, cs := range css {
		if cs != nil {
			cs.Close()
		}
	}

	slices.Sort(res.latencies)
	fmt.Printf("%-8s sessions=%d connect=%v calls=%d errors=%d throughput=%.0f/s  p50 %v  p95 %v  p99 %v  max %v\n",
		label, sessions, connected.Round(time.Millisecond), len(res.latencies), res.errors,
		float64(len(res.latencies))/elapsed.Seconds(), res.p(50), res.p(95), res.p(99), res.p(100))
	return res
}
