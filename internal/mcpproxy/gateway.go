package mcpproxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/skills"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
)

const (
	// sessionIdleTimeout closes downstream sessions that send nothing for this long.
	sessionIdleTimeout = 30 * time.Minute
	// identityIdleTimeout drops the per-identity server of someone with no session and
	// no activity for this long; it is rebuilt on their next connection.
	identityIdleTimeout = sessionIdleTimeout + 5*time.Minute
)

// Caller forwards a tool call to an upstream server.
type Caller interface {
	CallTool(ctx context.Context, c upstream.Call) (*mcp.CallToolResult, error)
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
	// It must agree with the UserID the SDK sees in auth.TokenInfo, which is what binds
	// an existing session to its owner.
	Identity func(*http.Request) string
	// ConnectURL returns the page where a user connects their account for a server.
	ConnectURL func(server string) string
	// UserCatalog returns the tools only this identity sees: those of per-user servers,
	// listed with the identity's own credentials.
	UserCatalog func(identity string) Catalog
	// OnNewIdentity runs when an identity first connects, e.g. to fetch its own tool lists.
	OnNewIdentity func(identity string)
	// Skills are served to identities that CanUseSkill allows; nil serves none.
	Skills      *skills.Catalog
	CanUseSkill func(identity, name string) bool
	// Audit records every tool call (without its arguments); nil records nothing.
	Audit  *audit.Recorder
	Logger *slog.Logger
}

// Gateway keeps one MCP server per identity, holding exactly the tools that identity may
// use. Changing those tools makes the SDK send notifications/tools/list_changed to the
// identity's sessions, so clients refresh without reconnecting.
type Gateway struct {
	opts Options

	mu      sync.RWMutex // guards catalog and servers; never held while syncing
	catalog Catalog
	servers map[string]*identityServer
}

type identityServer struct {
	srv      *mcp.Server
	lastUsed atomic.Int64 // unix nanoseconds

	mu      sync.Mutex                   // serializes syncs of this identity
	exposed map[string][sha256.Size]byte // tool name -> fingerprint currently registered
	own     Catalog                      // this identity's per-user tools, guarded by mu
}

func (s *identityServer) touch() { s.lastUsed.Store(time.Now().UnixNano()) }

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
	s, ok := g.servers[id]
	if !ok {
		s = &identityServer{srv: g.newServer(id), exposed: map[string][sha256.Size]byte{}}
		g.servers[id] = s
	}
	// Touch under g.mu so EvictIdle cannot remove a server that is being handed out.
	s.touch()
	g.mu.Unlock()
	if !ok {
		g.sync(id, s)
		if g.opts.OnNewIdentity != nil {
			g.opts.OnNewIdentity(id)
		}
	}
	return s.srv
}

// newServer creates an identity's MCP server, with the Agent Skills it may use.
func (g *Gateway) newServer(id string) *mcp.Server {
	// Advertise tools even while the list is empty, so clients listen for changes.
	caps := &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}}
	if g.opts.Skills != nil {
		skills.Capabilities(caps)
	}
	srv := mcp.NewServer(g.opts.Implementation, &mcp.ServerOptions{Logger: g.opts.Logger, Capabilities: caps})
	if g.opts.Skills != nil {
		allowed := func(name string) bool { return g.opts.CanUseSkill != nil && g.opts.CanUseSkill(id, name) }
		onRead := func(uri string) {
			g.opts.Audit.Record(audit.Event{ActorID: id, Action: "skill.read", Target: uri})
		}
		if err := skills.Install(srv, g.opts.Skills, allowed, onRead); err != nil {
			g.opts.Logger.Error("serving skills failed", "err", err)
		}
	}
	return srv
}

// SetCatalog replaces the set of available tools and updates every identity's server.
func (g *Gateway) SetCatalog(c Catalog) {
	g.mu.Lock()
	g.catalog = c
	targets := make(map[string]*identityServer, len(g.servers))
	for id, s := range g.servers {
		targets[id] = s
	}
	g.mu.Unlock()
	for id, s := range targets {
		g.sync(id, s)
	}
}

// Resync re-evaluates access for one identity, e.g. after its permissions changed.
func (g *Gateway) Resync(identity string) {
	g.mu.RLock()
	s, ok := g.servers[identity]
	g.mu.RUnlock()
	if ok {
		g.sync(identity, s)
	}
}

// ResyncAll re-evaluates access for every identity, e.g. after a group policy changed.
func (g *Gateway) ResyncAll() {
	g.mu.RLock()
	c := g.catalog
	g.mu.RUnlock()
	g.SetCatalog(c)
}

// EvictIdle forgets identities with no open session that have been idle for longer than
// identityIdleTimeout, so memory does not grow with everyone who ever connected.
func (g *Gateway) EvictIdle() {
	cutoff := time.Now().Add(-identityIdleTimeout).UnixNano()
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, s := range g.servers {
		if s.lastUsed.Load() > cutoff {
			continue
		}
		if hasSessions(s.srv) {
			continue
		}
		delete(g.servers, id)
	}
}

func hasSessions(srv *mcp.Server) bool {
	for range srv.Sessions() {
		return true
	}
	return false
}

// sync brings one identity's registered tools in line with the latest catalog. It always
// reads the current catalog, so concurrent syncs converge on the newest state.
func (g *Gateway) sync(id string, s *identityServer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g.mu.RLock()
	c := g.catalog
	g.mu.RUnlock()
	s.own = nil
	if g.opts.UserCatalog != nil {
		s.own = g.opts.UserCatalog(id)
	}

	want := make(map[string]Entry)
	for _, cat := range []Catalog{c, s.own} {
		for name, e := range cat {
			if g.opts.Authorizer.CanUseTool(id, e) {
				want[name] = e
			}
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
		s := g.servers[id]
		g.mu.RUnlock()
		if s != nil {
			s.touch()
			if !ok {
				s.mu.Lock()
				e, ok = s.own[name]
				s.mu.Unlock()
			}
		}
		if !ok || !g.opts.Authorizer.CanUseTool(id, e) {
			g.opts.Audit.Record(audit.Event{ActorID: id, Action: "tool.call", Target: name, Outcome: audit.Denied})
			return toolError(fmt.Sprintf("tool %q is not available to you", name)), nil
		}

		start := time.Now()
		res, err := g.opts.Caller.CallTool(ctx, upstream.Call{
			Identity: id, Server: e.Server, Tool: e.Original, Arguments: req.Params.Arguments,
		})
		outcome := audit.OK
		if err != nil || (res != nil && res.IsError) {
			outcome = audit.Failed
		}
		g.opts.Audit.Record(audit.Event{
			ActorID: id, Action: "tool.call", Target: e.Server + "/" + e.Original, Outcome: outcome,
			Details: map[string]any{"ms": time.Since(start).Milliseconds()},
		})
		if err != nil {
			var needs *upstream.NeedsConnection
			if errors.As(err, &needs) && g.opts.ConnectURL != nil {
				return toolError(fmt.Sprintf("Connect your %s account first: open %s in your browser, then try again.",
					e.Server, g.opts.ConnectURL(e.Server))), nil
			}
			g.opts.Logger.Warn("upstream tool call failed", "upstream", e.Server, "tool", e.Original, "err", err)
			return toolError(describe(e.Server, err)), nil
		}
		return res, nil
	}
}

// describe turns an upstream failure into a message safe to show the user. Details stay
// in the log: transport errors and upstream error messages can contain internal
// addresses or credentials.
func describe(server string, err error) string {
	var rpcErr *jsonrpc.Error
	switch {
	case errors.Is(err, upstream.ErrTimeout):
		return fmt.Sprintf("%s did not respond in time; try again later", server)
	case errors.As(err, &rpcErr):
		return fmt.Sprintf("%s could not complete the request (error %d)", server, rpcErr.Code)
	default:
		return fmt.Sprintf("cannot connect to %s right now; try again later", server)
	}
}

func toolError(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
