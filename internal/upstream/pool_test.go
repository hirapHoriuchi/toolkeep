package upstream

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/testutil/fakeupstream"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

var impl = &mcp.Implementation{Name: "toolkeep-test", Version: "test"}

func startFake(t *testing.T, token string) string {
	t.Helper()
	ts := httptest.NewServer(fakeupstream.Handler(token))
	t.Cleanup(ts.Close)
	return ts.URL
}

func textOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatal("empty result")
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func TestPoolListAndCall(t *testing.T) {
	url := startFake(t, "dummy-token")
	t.Setenv("TEST_FAKE_TOKEN_HEADER", "Bearer dummy-token")
	p := NewPool([]ServerConfig{{
		Name: "fake", URL: url,
		SecretHeaders: map[string]string{"Authorization": "TEST_FAKE_TOKEN_HEADER"},
	}}, impl, nil, discard)
	defer p.Close()

	p.RefreshAll(context.Background())
	if n := len(p.Tools()["fake"]); n != 4 {
		t.Fatalf("got %d tools, want 4", n)
	}
	select {
	case <-p.Changes():
	default:
		t.Error("first refresh must signal a change")
	}

	res, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "add", Arguments: []byte(`{"a":2,"b":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got := textOf(t, res); got != "5" {
		t.Errorf("add = %q", got)
	}

	// An unchanged refresh must not signal.
	p.RefreshAll(context.Background())
	select {
	case <-p.Changes():
		t.Error("unchanged refresh signalled a change")
	default:
	}
}

func TestPoolWrongCredentials(t *testing.T) {
	url := startFake(t, "dummy-token")
	p := NewPool([]ServerConfig{{Name: "fake", URL: url}}, impl, nil, discard)
	defer p.Close()
	_, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "echo", Arguments: []byte(`{"text":"x"}`)})
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

func TestPoolTimeout(t *testing.T) {
	url := startFake(t, "")
	p := NewPool([]ServerConfig{{Name: "fake", URL: url, Timeout: Duration(100 * time.Millisecond)}}, impl, nil, discard)
	defer p.Close()

	start := time.Now()
	_, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "sleep", Arguments: []byte(`{"ms":5000}`)})
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want ErrTimeout", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("timeout not enforced")
	}
}

func TestPoolUnknownServer(t *testing.T) {
	p := NewPool(nil, impl, nil, discard)
	if _, err := p.CallTool(context.Background(), Call{Server: "nope", Tool: "x"}); !errors.Is(err, ErrUnknownServer) {
		t.Errorf("err = %v", err)
	}
}

func TestPoolKeepsLastKnownToolsWhenUpstreamFails(t *testing.T) {
	fake := fakeupstream.Handler("")
	var down atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		fake.ServeHTTP(w, r)
	}))
	defer ts.Close()

	p := NewPool([]ServerConfig{{Name: "fake", URL: ts.URL}}, impl, nil, discard)
	defer p.Close()
	p.RefreshAll(context.Background())
	down.Store(true)
	p.Close() // force a reconnect on the next refresh
	p.RefreshAll(context.Background())
	if n := len(p.Tools()["fake"]); n != 4 {
		t.Errorf("after failure got %d tools, want last known 4", n)
	}
}

func TestPoolReconnectsAfterUpstreamRestart(t *testing.T) {
	// A fresh handler forgets all sessions, like a restarted upstream.
	var handler atomic.Pointer[http.Handler]
	first := fakeupstream.Handler("")
	handler.Store(&first)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*handler.Load()).ServeHTTP(w, r) }))
	defer ts.Close()

	p := NewPool([]ServerConfig{{Name: "fake", URL: ts.URL}}, impl, nil, discard)
	defer p.Close()
	if _, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "echo", Arguments: []byte(`{"text":"a"}`)}); err != nil {
		t.Fatal(err)
	}
	restarted := fakeupstream.Handler("")
	handler.Store(&restarted)
	res, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "echo", Arguments: []byte(`{"text":"b"}`)})
	if err != nil {
		t.Fatalf("call after restart: %v", err)
	}
	if got := textOf(t, res); got != "b" {
		t.Errorf("echo = %q", got)
	}
}

func TestPoolDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		http.Error(w, "no", http.StatusNotFound)
	}))
	defer elsewhere.Close()
	redirector := httptest.NewServer(http.RedirectHandler(elsewhere.URL+"/mcp", http.StatusTemporaryRedirect))
	defer redirector.Close()

	t.Setenv("TEST_FAKE_TOKEN_HEADER", "Bearer dummy-token")
	p := NewPool([]ServerConfig{{
		Name: "fake", URL: redirector.URL,
		SecretHeaders: map[string]string{"Authorization": "TEST_FAKE_TOKEN_HEADER"},
	}}, impl, nil, discard)
	defer p.Close()

	if _, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "echo"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
	if leaked.Load() {
		t.Error("credentials were sent to the redirect target")
	}
}

func TestSlowConnectDoesNotBlockShortCalls(t *testing.T) {
	// The upstream accepts the connection but never answers, so connecting hangs.
	hang := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	defer ts.Close() // runs last: it waits for handlers, which close(hang) releases
	defer close(hang)

	p := NewPool([]ServerConfig{{Name: "fake", URL: ts.URL, Timeout: Duration(200 * time.Millisecond)}}, impl, nil, discard)
	defer p.Close()
	go p.RefreshAll(context.Background()) // holds the connect gate for up to connectTimeout
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	_, err := p.CallTool(context.Background(), Call{Server: "fake", Tool: "echo"})
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("call waited %v behind the slow connect", elapsed)
	}
}

type userCreds struct{}

func (userCreds) Header(_ context.Context, identity, _ string) (Credential, error) {
	if identity != "ann" {
		return Credential{}, ErrNotConnected
	}
	return Credential{Header: http.Header{"Authorization": {"Bearer dummy-token"}}}, nil
}

func (userCreds) Rejected(context.Context, string, string, int64) {}

// A per-user server added or changed later fetches the lists of users already known,
// instead of leaving them on the connect placeholder.
func TestPoolRefreshesKnownUsersOnNewServers(t *testing.T) {
	url := startFake(t, "dummy-token")
	p := NewPool(nil, impl, userCreds{}, discard)
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx, time.Hour)
	p.RefreshUser("ann")

	p.SetServers([]ServerConfig{{Name: "mine", URL: url, Auth: AuthConfig{Type: AuthUserHeaders, Fields: []HeaderField{{Header: "Authorization"}}}}})
	deadline := time.Now().Add(5 * time.Second)
	for len(p.UserTools("ann")["mine"]) != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("user tools = %v", p.UserTools("ann")["mine"])
		}
		time.Sleep(20 * time.Millisecond)
	}
}
