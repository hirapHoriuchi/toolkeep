package mcpproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
)

type fakeCaller struct {
	err  error
	got  chan string // "server/tool args"
	text string
}

func (f *fakeCaller) CallTool(_ context.Context, c upstream.Call) (*mcp.CallToolResult, error) {
	if f.got != nil {
		f.got <- fmt.Sprintf("%s:%s/%s %s", c.Identity, c.Server, c.Tool, c.Arguments)
	}
	if f.err != nil {
		return nil, f.err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: f.text}}}, nil
}

// onlyPrefix lets identity X use tools whose server name starts with X.
type onlyPrefix struct{}

func (onlyPrefix) CanUseTool(id string, e Entry) bool { return strings.HasPrefix(e.Server, id) }

const userHeader = "X-Test-User"

func startGateway(t *testing.T, caller Caller, authz Authorizer, tools map[string][]*mcp.Tool) (*Gateway, string) {
	t.Helper()
	g := New(Options{
		Implementation: &mcp.Implementation{Name: "toolkeep-test", Version: "test"},
		Caller:         caller,
		Authorizer:     authz,
		Identity:       func(r *http.Request) string { return r.Header.Get(userHeader) },
		Logger:         discard,
	})
	g.SetCatalog(BuildCatalog(tools, discard))
	ts := httptest.NewServer(g.Handler())
	t.Cleanup(ts.Close)
	return g, ts.URL
}

type userTransport struct{ user string }

func (u userTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(userHeader, u.user)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, url, user string, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, opts)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   url,
		HTTPClient: &http.Client{Transport: userTransport{user}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func text(res *mcp.CallToolResult) string {
	if len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(*mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

func TestListAndCall(t *testing.T) {
	caller := &fakeCaller{got: make(chan string, 1), text: "pong"}
	_, url := startGateway(t, caller, nil, map[string][]*mcp.Tool{
		"alpha": {objTool("ping")},
		"beta":  {objTool("ping")},
	})
	cs := connect(t, url, "", nil)

	if got, want := toolNames(t, cs), []string{"alpha__ping", "beta__ping"}; !slices.Equal(got, want) {
		t.Fatalf("tools = %v, want %v", got, want)
	}

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "beta__ping", Arguments: map[string]any{"n": 1}})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || text(res) != "pong" {
		t.Errorf("result = %+v", res)
	}
	if got := <-caller.got; got != `:beta/ping {"n":1}` {
		t.Errorf("forwarded %q", got)
	}
}

func TestUpstreamErrorsBecomeToolErrors(t *testing.T) {
	tests := map[string]struct {
		err  error
		want string
	}{
		"timeout":     {fmt.Errorf("%w after 1s", upstream.ErrTimeout), "did not respond in time"},
		"unavailable": {fmt.Errorf("%w: dial tcp 10.0.0.1:443", upstream.ErrUnavailable), "cannot connect to alpha"},
		"rpc error": {
			fmt.Errorf("%w: %w", upstream.ErrUnavailable, &jsonrpc.Error{Code: -32602, Message: "dial tcp 10.0.0.1:443"}),
			"could not complete the request (error -32602)",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, url := startGateway(t, &fakeCaller{err: tt.err}, nil, map[string][]*mcp.Tool{"alpha": {objTool("ping")}})
			cs := connect(t, url, "", nil)
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__ping"})
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(text(res), tt.want) {
				t.Errorf("result = %q (isError=%v), want %q", text(res), res.IsError, tt.want)
			}
			if strings.Contains(text(res), "10.0.0.1") {
				t.Error("internal address leaked to the client")
			}
		})
	}
}

func TestAuthorizerFiltersPerIdentity(t *testing.T) {
	_, url := startGateway(t, &fakeCaller{text: "ok"}, onlyPrefix{}, map[string][]*mcp.Tool{
		"alpha": {objTool("a")},
		"beta":  {objTool("b")},
	})
	if got := toolNames(t, connect(t, url, "alpha", nil)); !slices.Equal(got, []string{"alpha__a"}) {
		t.Errorf("alpha sees %v", got)
	}
	beta := connect(t, url, "beta", nil)
	if got := toolNames(t, beta); !slices.Equal(got, []string{"beta__b"}) {
		t.Errorf("beta sees %v", got)
	}
	// Calling a tool that is not in your list must fail.
	if _, err := beta.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__a"}); err == nil {
		t.Error("beta could call alpha__a")
	}
}

func TestCatalogChangeNotifiesClients(t *testing.T) {
	g, url := startGateway(t, &fakeCaller{text: "ok"}, nil, map[string][]*mcp.Tool{"alpha": {objTool("a")}})
	changed := make(chan struct{}, 1)
	cs := connect(t, url, "", &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			select {
			case changed <- struct{}{}:
			default:
			}
		},
	})
	if got := toolNames(t, cs); !slices.Equal(got, []string{"alpha__a"}) {
		t.Fatalf("initial tools %v", got)
	}

	g.SetCatalog(BuildCatalog(map[string][]*mcp.Tool{"alpha": {objTool("b")}}, discard))

	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no tools/list_changed notification")
	}
	if got := toolNames(t, cs); !slices.Equal(got, []string{"alpha__b"}) {
		t.Errorf("tools after change %v", got)
	}
}

func TestRemovedToolIsRejectedAtCallTime(t *testing.T) {
	g, url := startGateway(t, &fakeCaller{text: "ok"}, nil, map[string][]*mcp.Tool{"alpha": {objTool("a")}})
	cs := connect(t, url, "", nil)
	g.SetCatalog(Catalog{})
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__a"}); err == nil {
		t.Error("removed tool was still callable")
	}
}

// Compile-time check that the upstream pool satisfies Caller.
var _ Caller = (*upstream.Pool)(nil)

func TestIdentityIsPassedUpstream(t *testing.T) {
	caller := &fakeCaller{got: make(chan string, 1), text: "ok"}
	_, url := startGateway(t, caller, nil, map[string][]*mcp.Tool{"alpha": {objTool("a")}})
	cs := connect(t, url, "user-1", nil)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "alpha__a"}); err != nil {
		t.Fatal(err)
	}
	if got := <-caller.got; !strings.HasPrefix(got, "user-1:alpha/a") {
		t.Errorf("forwarded %q", got)
	}
}

func TestEvictIdle(t *testing.T) {
	g, url := startGateway(t, &fakeCaller{text: "ok"}, nil, map[string][]*mcp.Tool{"alpha": {objTool("a")}})
	cs := connect(t, url, "active", nil)
	toolNames(t, cs)

	g.mu.Lock()
	g.servers["stale"] = &identityServer{srv: mcp.NewServer(g.opts.Implementation, nil)}
	old := time.Now().Add(-2 * identityIdleTimeout).UnixNano()
	g.servers["stale"].lastUsed.Store(old)
	g.servers["active"].lastUsed.Store(old) // idle, but it still has an open session
	g.mu.Unlock()

	g.EvictIdle()

	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.servers["stale"]; ok {
		t.Error("idle identity without sessions was kept")
	}
	if _, ok := g.servers["active"]; !ok {
		t.Error("identity with an open session was evicted")
	}
}
