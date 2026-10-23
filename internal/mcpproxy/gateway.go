package mcpproxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"drawbridge/internal/upstream"
)

// sessionIdleTimeout closes downstream sessions that send nothing for this long.
const sessionIdleTimeout = 30 * time.Minute

// Caller forwards a tool call to an upstream server.
type Caller interface {
	CallTool(ctx context.Context, server, tool string, args json.RawMessage) (*mcp.CallToolResult, error)
}

// Authorizer decides which tools a caller may see and call.
type Authorizer interface {
	CanUseTool(identity string, e Entry) bool
}

// AllowAll lets every caller use every tool. It is used until access control is configured.
type AllowAll struct{}

// CanUseTool always returns true.
func (AllowAll) CanUseTool(string, Entry) bool { return true }

// Options configures a Gateway.
type Options struct {
	Implementation *mcp.Implementation
	Caller         Caller
	Authorizer     Authorizer
	// Identity returns the caller's identity for a request; nil means everyone is "".
	Identity func(*http.Request) string
	Logger   *slog.Logger
}

// Gateway keeps one MCP server per identity, holding exactly the tools that identity may
// use. Changing those tools makes the SDK send notifications/tools/list_changed to the
// identity's sessions, so clients refresh without reconnecting.
type Gateway struct {
	opts Options

	mu      sync.RWMutex
	catalog Catalog
	servers map[string]*identityServer
}

type identityServer struct {
	srv     *mcp.Server
	exposed map[string][sha256.Size]byte // tool name -> fingerprint currently registered
}

// New creates a Gateway with an empty catalog.
func New(opts Options) *Gateway {
	if opts.Authorizer == nil {
		opts.Authorizer = AllowAll{}
	}
	if opts.Identity == nil {
		opts.Identity = func(*http.Request) string { return "" }
	}
	return &Gateway{opts: opts, catalog: Catalog{}, servers: map[string]*identityServer{}}
}

// Handler returns the Streamable HTTP handler for the MCP endpoint.
func (g *Gateway) Handler() http.Handler {
	return mcp.NewStreamableHTTPHandler(g.serverFor, &mcp.StreamableHTTPOptions{
		SessionTimeout: sessionIdleTimeout,
		Logger:         g.opts.Logger,
	})
}

func (g *Gateway) serverFor(r *http.Request) *mcp.Server {
	id := g.opts.Identity(r)
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.servers[id]
	if !ok {
		s = &identityServer{
			srv: mcp.NewServer(g.opts.Implementation, &mcp.ServerOptions{
				Logger: g.opts.Logger,
				// Advertise tools even while the list is empty, so clients listen for changes.
				Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
			}),
			exposed: map[string][sha256.Size]byte{},
		}
		g.servers[id] = s
		g.syncLocked(id, s)
	}
	return s.srv
}

// SetCatalog replaces the set of available tools and updates every identity's server.
func (g *Gateway) SetCatalog(c Catalog) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.catalog = c
	for id, s := range g.servers {
		g.syncLocked(id, s)
	}
}

// Resync re-evaluates access for one identity, e.g. after its permissions changed.
func (g *Gateway) Resync(identity string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.servers[identity]; ok {
		g.syncLocked(identity, s)
	}
}

func (g *Gateway) syncLocked(id string, s *identityServer) {
	want := make(map[string]Entry)
	for name, e := range g.catalog {
		if g.opts.Authorizer.CanUseTool(id, e) {
			want[name] = e
		}
	}

	var remove []string
	for name, fp := range s.exposed {
		if e, ok := want[name]; !ok || e.Fingerprint != fp {
			remove = append(remove, name)
			delete(s.exposed, name)
		}
	}
	if len(remove) > 0 {
		s.srv.RemoveTools(remove...)
	}
	for name, e := range want {
		if _, ok := s.exposed[name]; ok {
			continue
		}
		if err := addTool(s.srv, e.Tool, g.handler(id, name)); err != nil {
			g.opts.Logger.Error("registering tool failed", "tool", name, "err", err)
			continue
		}
		s.exposed[name] = e.Fingerprint
	}
}

// addTool guards against AddTool panics; BuildCatalog already rejects the known causes.
func addTool(srv *mcp.Server, t *mcp.Tool, h mcp.ToolHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	srv.AddTool(t, h)
	return nil
}

func (g *Gateway) handler(id, name string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// Re-check at call time: the client's tool list may predate a permission change.
		g.mu.RLock()
		e, ok := g.catalog[name]
		allowed := ok && g.opts.Authorizer.CanUseTool(id, e)
		g.mu.RUnlock()
		if !allowed {
			return toolError(fmt.Sprintf("tool %q is not available to you", name)), nil
		}

		res, err := g.opts.Caller.CallTool(ctx, e.Server, e.Original, req.Params.Arguments)
		if err != nil {
			g.opts.Logger.Warn("upstream tool call failed", "upstream", e.Server, "tool", e.Original, "err", err)
			return toolError(describe(e.Server, err)), nil
		}
		return res, nil
	}
}

// describe turns an upstream failure into a message safe to show the user. Transport
// details stay in the log because they can contain internal addresses.
func describe(server string, err error) string {
	var rpcErr *jsonrpc.Error
	switch {
	case errors.Is(err, upstream.ErrTimeout):
		return fmt.Sprintf("%s did not respond in time; try again later", server)
	case errors.As(err, &rpcErr):
		return fmt.Sprintf("%s returned an error: %s", server, rpcErr.Message)
	default:
		return fmt.Sprintf("cannot connect to %s right now; try again later", server)
	}
}

func toolError(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
