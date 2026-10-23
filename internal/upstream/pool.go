package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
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

// Call is one tool invocation on behalf of a user.
type Call struct {
	Identity  string // the signed-in user; selects per-user upstream credentials
	Server    string
	Tool      string
	Arguments json.RawMessage
}

// Pool holds every upstream server and the last tool lists they reported. Shared servers
// have one list for everyone. Per-user servers have one list per user, fetched with that
// user's own credential and shown only to them. A failed refresh keeps the previous list,
// so tools stay visible while an upstream is down.
type Pool struct {
	impl   *mcp.Implementation
	creds  Credentials
	base   http.RoundTripper
	logger *slog.Logger

	mu        sync.RWMutex
	servers   map[string]*Server
	watchers  map[string]context.CancelFunc
	runCtx    context.Context // set by Run; servers added later are watched under it
	interval  time.Duration
	tools     map[string][]*mcp.Tool            // shared servers
	userTools map[string]map[string][]*mcp.Tool // per-user server -> identity -> tools
	// identities are the users whose per-user lists were asked for, so servers added or
	// changed later fetch theirs too.
	identities map[string]struct{}

	changed     chan struct{} // signalled (coalesced) when a shared tool list changes
	userChanged func(identity string)
}

// NewPool creates connections for cfgs. creds supplies per-user and client-credential
// tokens and may be nil if no server needs them. Nothing is contacted until Run or a call.
func NewPool(cfgs []ServerConfig, impl *mcp.Implementation, creds Credentials, logger *slog.Logger) *Pool {
	if creds == nil {
		creds = noCredentials{}
	}
	p := &Pool{
		impl:   impl,
		creds:  creds,
		logger: logger,
		base: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConnsPerHost: maxIdleConnsPerHost,
			IdleConnTimeout:     idleConnTimeout,
			ForceAttemptHTTP2:   true,
		},
		servers:    map[string]*Server{},
		watchers:   map[string]context.CancelFunc{},
		tools:      map[string][]*mcp.Tool{},
		userTools:  map[string]map[string][]*mcp.Tool{},
		identities: map[string]struct{}{},
		changed:    make(chan struct{}, 1),
	}
	for _, cfg := range cfgs {
		p.servers[cfg.Name] = newServer(cfg, impl, p.base, creds, logger)
	}
	return p
}

// OnUserToolsChanged registers f to run when a user's per-user tool lists change.
func (p *Pool) OnUserToolsChanged(f func(identity string)) { p.userChanged = f }

// Configs returns the server definitions.
func (p *Pool) Configs() []ServerConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ServerConfig, 0, len(p.servers))
	for _, s := range p.servers {
		out = append(out, s.cfg)
	}
	return out
}

// Config returns one server's definition.
func (p *Pool) Config(name string) (ServerConfig, bool) {
	s, ok := p.server(name)
	if !ok {
		return ServerConfig{}, false
	}
	return s.cfg, true
}

func (p *Pool) server(name string) (*Server, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	s, ok := p.servers[name]
	return s, ok
}

// SetServers replaces the set of servers: new ones are added, removed ones closed, and
// changed ones reconnected. Tool lists of removed or changed servers are dropped.
func (p *Pool) SetServers(cfgs []ServerConfig) {
	want := map[string]ServerConfig{}
	for _, c := range cfgs {
		want[c.Name] = c
	}
	p.mu.Lock()
	var closing []*Server
	var started []*Server
	for name, s := range p.servers {
		if c, ok := want[name]; ok && reflect.DeepEqual(c, s.cfg) {
			delete(want, name)
			continue
		}
		closing = append(closing, s)
		delete(p.servers, name)
		delete(p.tools, name)
		delete(p.userTools, name)
		if cancel := p.watchers[name]; cancel != nil {
			cancel()
			delete(p.watchers, name)
		}
	}
	for name, c := range want {
		s := newServer(c, p.impl, p.base, p.creds, p.logger)
		p.servers[name] = s
		started = append(started, s)
	}
	runCtx := p.runCtx
	identities := slices.Collect(maps.Keys(p.identities))
	p.mu.Unlock()

	for _, s := range closing {
		go s.Close()
	}
	if runCtx != nil {
		for _, s := range started {
			p.startWatch(runCtx, s)
		}
	}
	// Per-user lists were dropped with the old servers; fetch them again for everyone
	// who already uses the gateway, rather than leaving them on the connect placeholder.
	for _, s := range started {
		if s.cfg.PerUser() {
			for _, id := range identities {
				go p.refreshUser(context.WithoutCancel(orBackground(runCtx)), s, id)
			}
		}
	}
	p.signal()
}

// Changes is signalled whenever the shared tool lists change.
func (p *Pool) Changes() <-chan struct{} { return p.changed }

func (p *Pool) signal() {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

// Tools returns a snapshot of the shared servers' tool lists.
func (p *Pool) Tools() map[string][]*mcp.Tool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return maps.Clone(p.tools)
}

// UserTools returns identity's tool lists for the per-user servers: their own tools
// once connected, otherwise a single tool that explains how to connect.
func (p *Pool) UserTools(identity string) map[string][]*mcp.Tool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := map[string][]*mcp.Tool{}
	for name, s := range p.servers {
		if !s.cfg.PerUser() {
			continue
		}
		if tools, ok := p.userTools[name][identity]; ok {
			out[name] = tools
		} else {
			out[name] = connectPlaceholder(name)
		}
	}
	return out
}

// connectPlaceholder stands in for a per-user server's tools until the user connects.
func connectPlaceholder(server string) []*mcp.Tool {
	return []*mcp.Tool{{
		Name:        ConnectTool,
		Description: "Connect your " + server + " account to Drawbridge. Call this to get the sign-in link; the server's tools appear once connected.",
		InputSchema: map[string]any{"type": "object"},
	}}
}

// Run keeps every tool list fresh until ctx is cancelled. Each server has its own worker,
// so a slow upstream never delays another one's refresh.
func (p *Pool) Run(ctx context.Context, interval time.Duration) {
	p.mu.Lock()
	p.runCtx, p.interval = ctx, interval
	servers := make([]*Server, 0, len(p.servers))
	for _, s := range p.servers {
		servers = append(servers, s)
	}
	p.mu.Unlock()
	for _, s := range servers {
		p.startWatch(ctx, s)
	}
	<-ctx.Done()
}

func (p *Pool) startWatch(ctx context.Context, s *Server) {
	wctx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	if old := p.watchers[s.Name()]; old != nil {
		old()
	}
	p.watchers[s.Name()] = cancel
	interval := p.interval
	p.mu.Unlock()
	go p.watch(wctx, s, interval)
}

func (p *Pool) watch(ctx context.Context, s *Server, interval time.Duration) {
	p.refreshServer(ctx, s)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.evictIdle()
		case <-s.refresh:
		}
		p.refreshServer(ctx, s)
	}
}

// refreshServer refetches a shared server's list, or the lists of every user with an
// open session on a per-user server.
func (p *Pool) refreshServer(ctx context.Context, s *Server) {
	if !s.cfg.PerUser() {
		p.refreshShared(ctx, s)
		return
	}
	for _, id := range s.activeIdentities() {
		p.refreshUser(ctx, s, id)
	}
}

// RefreshAll refetches every shared tool list in parallel and waits for the results.
func (p *Pool) RefreshAll(ctx context.Context) {
	p.mu.RLock()
	servers := make([]*Server, 0, len(p.servers))
	for _, s := range p.servers {
		if !s.cfg.PerUser() {
			servers = append(servers, s)
		}
	}
	p.mu.RUnlock()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Go(func() { p.refreshShared(ctx, s) })
	}
	wg.Wait()
}

func (p *Pool) refreshShared(ctx context.Context, s *Server) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	tools, err := s.ListTools(ctx, "")
	if err != nil {
		p.logger.Warn("tool list refresh failed; keeping last known list", "upstream", s.Name(), "err", err)
		return
	}
	p.mu.Lock()
	if p.servers[s.Name()] != s {
		p.mu.Unlock()
		return // the server was replaced meanwhile
	}
	old, had := p.tools[s.Name()]
	same := had && sameTools(old, tools)
	if !same {
		p.tools[s.Name()] = tools
	}
	p.mu.Unlock()
	if !same {
		p.logger.Info("tool list updated", "upstream", s.Name(), "tools", len(tools))
		p.signal()
	}
}

// RefreshUser refetches identity's tool lists for every per-user server in the
// background, e.g. when the user connects or first opens a session.
func (p *Pool) RefreshUser(identity string) {
	p.mu.Lock()
	p.identities[identity] = struct{}{}
	p.mu.Unlock()
	p.mu.RLock()
	var servers []*Server
	for _, s := range p.servers {
		if s.cfg.PerUser() {
			servers = append(servers, s)
		}
	}
	p.mu.RUnlock()
	for _, s := range servers {
		go p.refreshUser(context.Background(), s, identity)
	}
}

func (p *Pool) refreshUser(ctx context.Context, s *Server, identity string) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	tools, err := s.ListTools(ctx, identity)
	notConnected := errors.Is(err, ErrNotConnected)
	if err != nil && !notConnected {
		p.logger.Warn("refreshing a user's tool list failed; keeping the last one", "upstream", s.Name(), "err", err)
		return
	}
	p.mu.Lock()
	if p.servers[s.Name()] != s {
		p.mu.Unlock()
		return
	}
	byUser := p.userTools[s.Name()]
	if byUser == nil {
		byUser = map[string][]*mcp.Tool{}
		p.userTools[s.Name()] = byUser
	}
	old, had := byUser[identity]
	var changed bool
	if notConnected {
		changed = had
		delete(byUser, identity)
	} else {
		changed = !had || !sameTools(old, tools)
		byUser[identity] = tools
	}
	notify := p.userChanged
	p.mu.Unlock()
	if changed && notify != nil {
		notify(identity)
	}
}

func orBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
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
	s, ok := p.server(c.Server)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownServer, c.Server)
	}
	res, err := s.CallTool(ctx, c.Identity, c.Tool, c.Arguments)
	var needs *NeedsConnection
	if errors.As(err, &needs) {
		// The user's credential is gone; show the connect placeholder again.
		go p.refreshUser(context.Background(), s, c.Identity)
	}
	return res, err
}

// Close ends all upstream sessions.
func (p *Pool) Close() {
	p.mu.Lock()
	servers := maps.Clone(p.servers)
	for _, cancel := range p.watchers {
		cancel()
	}
	p.mu.Unlock()
	for _, s := range servers {
		s.Close()
	}
}
