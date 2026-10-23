// Package e2e exercises a running gateway, started with the development compose stack.
package e2e

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func gatewayURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("DRAWBRIDGE_E2E_URL")
	if url == "" {
		t.Skip("DRAWBRIDGE_E2E_URL not set")
	}
	return url
}

func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "drawbridge-e2e", Version: "test"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: gatewayURL(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

func TestToolsAreNamespaced(t *testing.T) {
	cs := connect(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	for _, want := range []string{"fake__echo", "fake__add", "fake__sleep", "fake__fail"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing %s in %v", want, names)
		}
	}
}

func TestCallsAreForwarded(t *testing.T) {
	cs := connect(t)
	if out, isErr := call(t, cs, "fake__echo", map[string]any{"text": "hello"}); isErr || out != "hello" {
		t.Errorf("echo = %q (isError=%v)", out, isErr)
	}
	if out, isErr := call(t, cs, "fake__add", map[string]any{"a": 2, "b": 40}); isErr || out != "42" {
		t.Errorf("add = %q (isError=%v)", out, isErr)
	}
}

func TestUpstreamToolErrorPassesThrough(t *testing.T) {
	out, isErr := call(t, connect(t), "fake__fail", nil)
	if !isErr || out != "this tool always fails" {
		t.Errorf("fail = %q (isError=%v)", out, isErr)
	}
}

func TestUpstreamTimeoutIsReported(t *testing.T) {
	// deploy/dev-upstreams.json sets a 2s timeout for the fake upstream.
	start := time.Now()
	out, isErr := call(t, connect(t), "fake__sleep", map[string]any{"ms": 10000})
	if !isErr || !strings.Contains(out, "did not respond in time") {
		t.Errorf("sleep = %q (isError=%v)", out, isErr)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("timeout took %v", elapsed)
	}
}

func TestUnknownToolIsRejected(t *testing.T) {
	cs := connect(t)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "fake__nope"}); err == nil {
		t.Error("unknown tool call succeeded")
	}
}
