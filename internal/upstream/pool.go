package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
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

// Pool holds every upstream server and the last tool list each one reported. A failed
// refresh keeps the previous list, so tools stay visible while an upstream is down.
type Pool struct {
	servers map[string]*Server
	logger  *slog.Logger

	mu    sync.RWMutex
	tools map[string][]*mcp.Tool

	refresh chan string   // server names whose tool list should be refetched
	changed chan struct{} // signalled (coalesced) when any tool list changes
}

// NewPool creates connections for cfgs. Nothing is contacted until Run or a call.
func NewPool(cfgs []ServerConfig, impl *mcp.Implementation, logger *slog.Logger) *Pool {
	p := &Pool{
		servers: make(map[string]*Server, len(cfgs)),
		logger:  logger,
		tools:   make(map[string][]*mcp.Tool, len(cfgs)),
		refresh: make(chan string, len(cfgs)+1),
		changed: make(chan struct{}, 1),
	}
	base := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConnsPerHost: maxIdleConnsPerHost,
		IdleConnTimeout:     idleConnTimeout,
		ForceAttemptHTTP2:   true,
	}
	for _, cfg := range cfgs {
		p.servers[cfg.Name] = newServer(cfg, impl, base, logger, p.requestRefresh)
	}
	return p
}

func (p *Pool) requestRefresh(name string) {
	select {
	case p.refresh <- name:
	default: // a refresh is already queued; it will pick up the change
	}
}

// Changes is signalled whenever the combined tool list changes.
func (p *Pool) Changes() <-chan struct{} { return p.changed }

// Tools returns a snapshot of the last known tool list per server.
func (p *Pool) Tools() map[string][]*mcp.Tool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return maps.Clone(p.tools)
}

// Run refreshes all tool lists now, then on every interval and whenever an upstream
// announces a change, until ctx is cancelled.
func (p *Pool) Run(ctx context.Context, interval time.Duration) {
	p.RefreshAll(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.RefreshAll(ctx)
		case name := <-p.refresh:
			p.refreshOne(ctx, name)
		}
	}
}

// RefreshAll refetches every tool list in parallel.
func (p *Pool) RefreshAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, name := range slices.Sorted(maps.Keys(p.servers)) {
		wg.Go(func() { p.refreshOne(ctx, name) })
	}
	wg.Wait()
}

func (p *Pool) refreshOne(ctx context.Context, name string) {
	s, ok := p.servers[name]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	tools, err := s.ListTools(ctx)
	if err != nil {
		p.logger.Warn("tool list refresh failed; keeping last known list", "upstream", name, "err", err)
		return
	}

	p.mu.Lock()
	old, had := p.tools[name]
	same := had && sameTools(old, tools)
	if !same {
		p.tools[name] = tools
	}
	p.mu.Unlock()

	if !same {
		p.logger.Info("tool list updated", "upstream", name, "tools", len(tools))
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

// CallTool forwards a tool call to the named server.
func (p *Pool) CallTool(ctx context.Context, server, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	s, ok := p.servers[server]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownServer, server)
	}
	return s.CallTool(ctx, tool, args)
}

// Close ends all upstream sessions.
func (p *Pool) Close() {
	for _, s := range p.servers {
		s.Close()
	}
}
