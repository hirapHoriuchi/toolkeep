package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Connection-pool sizing for upstream HTTP traffic. Many concurrent tool calls go to a
// handful of hosts, so keep plenty of idle connections per host.
const (
	maxIdleConnsPerHost = 100
	idleConnTimeout     = 90 * time.Second
	listTimeout         = 30 * time.Second
)

// Call is one tool invocation on behalf of a user.
type Call struct {
	Identity  string // the signed-in user; selects per-user upstream credentials
	Server    string
	Tool      string
	Arguments json.RawMessage
}

// Pool holds every upstream server and the last tool list each one reported. A failed
// refresh keeps the previous list, so tools stay visible while an upstream is down.
type Pool struct {
	servers map[string]*Server
	logger  *slog.Logger

	mu    sync.RWMutex
	tools map[string][]*mcp.Tool

	changed chan struct{} // signalled (coalesced) when any tool list changes
}

// NewPool creates connections for cfgs. Nothing is contacted until Run or a call.
func NewPool(cfgs []ServerConfig, impl *mcp.Implementation, logger *slog.Logger) *Pool {
	p := &Pool{
		servers: make(map[string]*Server, len(cfgs)),
		logger:  logger,
		tools:   make(map[string][]*mcp.Tool, len(cfgs)),
		changed: make(chan struct{}, 1),
	}
	base := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConnsPerHost: maxIdleConnsPerHost,
		IdleConnTimeout:     idleConnTimeout,
		ForceAttemptHTTP2:   true,
	}
	for _, cfg := range cfgs {
		p.servers[cfg.Name] = newServer(cfg, impl, base, logger)
	}
	return p
}

// Changes is signalled whenever the combined tool list changes.
func (p *Pool) Changes() <-chan struct{} { return p.changed }

// Tools returns a snapshot of the last known tool list per server.
func (p *Pool) Tools() map[string][]*mcp.Tool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return maps.Clone(p.tools)
}

// Run keeps every tool list fresh until ctx is cancelled. Each server has its own worker,
// so a slow upstream never delays another one's refresh.
func (p *Pool) Run(ctx context.Context, interval time.Duration) {
	var wg sync.WaitGroup
	for _, s := range p.servers {
		wg.Go(func() { p.watch(ctx, s, interval) })
	}
	wg.Wait()
}

func (p *Pool) watch(ctx context.Context, s *Server, interval time.Duration) {
	p.refreshOne(ctx, s)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.refresh:
		}
		p.refreshOne(ctx, s)
	}
}

// RefreshAll refetches every tool list in parallel and waits for the results.
func (p *Pool) RefreshAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range p.servers {
		wg.Go(func() { p.refreshOne(ctx, s) })
	}
	wg.Wait()
}

func (p *Pool) refreshOne(ctx context.Context, s *Server) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	tools, err := s.ListTools(ctx)
	if err != nil {
		p.logger.Warn("tool list refresh failed; keeping last known list", "upstream", s.Name(), "err", err)
		return
	}

	p.mu.Lock()
	old, had := p.tools[s.Name()]
	same := had && sameTools(old, tools)
	if !same {
		p.tools[s.Name()] = tools
	}
	p.mu.Unlock()

	if !same {
		p.logger.Info("tool list updated", "upstream", s.Name(), "tools", len(tools))
		select {
		case p.changed <- struct{}{}:
		default:
		}
	}
}

func sameTools(a, b []*mcp.Tool) bool {
	if len(a) != len(b) {
		return false
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// CallTool forwards a tool call to its server.
func (p *Pool) CallTool(ctx context.Context, c Call) (*mcp.CallToolResult, error) {
	s, ok := p.servers[c.Server]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownServer, c.Server)
	}
	return s.CallTool(ctx, c.Tool, c.Arguments)
}

// Close ends all upstream sessions.
func (p *Pool) Close() {
	for _, s := range p.servers {
		s.Close()
	}
}
