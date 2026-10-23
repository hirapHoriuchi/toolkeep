package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Timeouts and limits for session management with upstream servers.
const (
	connectTimeout = 10 * time.Second
	// cleanupTimeout bounds the DELETE that ends a session, so an unresponsive upstream
	// cannot stall the caller that dropped the session.
	cleanupTimeout = 5 * time.Second
	// userConnIdle closes a user's session with an upstream after this much inactivity.
	userConnIdle = 30 * time.Minute
)

// ConnectTool is the tool offered for a per-user server until its tools are known. Calling
// it returns the link where the user connects their account.
const ConnectTool = "drawbridge_connect"

// Errors returned by CallTool, so callers can explain failures to users.
var (
	ErrTimeout       = errors.New("upstream did not respond in time")
	ErrUnavailable   = errors.New("upstream is unavailable")
	ErrUnknownServer = errors.New("unknown upstream server")
	// ErrNotConnected means the user has no usable credential for the server.
	ErrNotConnected = errors.New("not connected")
)

// NeedsConnection is returned when the user must connect their account first.
type NeedsConnection struct{ Server string }

func (e *NeedsConnection) Error() string { return "connect your account for " + e.Server + " first" }

// Credential is the headers that authenticate one request, and the revision of the
// stored credential they came from.
type Credential struct {
	Header   http.Header
	Revision int64
}

// Credentials supplies credentials that are not fixed in the configuration.
type Credentials interface {
	// Header returns the credential of identity for server ("" for shared credentials
	// such as OAuth client credentials). It returns an error wrapping ErrNotConnected
	// when the user has not connected.
	Header(ctx context.Context, identity, server string) (Credential, error)
	// Rejected reports that the upstream refused identity's credential (HTTP 401). The
	// revision ensures a late rejection of an old credential cannot remove a newer one.
	Rejected(ctx context.Context, identity, server string, revision int64)
}

// noCredentials is used when nothing needs dynamic credentials.
type noCredentials struct{}

func (noCredentials) Header(context.Context, string, string) (Credential, error) {
	return Credential{}, ErrNotConnected
}
func (noCredentials) Rejected(context.Context, string, string, int64) {}

// Server is one upstream MCP server.
type Server struct {
	cfg     ServerConfig
	logger  *slog.Logger
	client  *mcp.Client
	base    http.RoundTripper
	creds   Credentials
	refresh chan struct{} // capacity 1: a pending tool-list refresh for this server

	shared *conn // for servers whose credentials are the same for everyone

	mu    sync.Mutex
	users map[string]*userConn // identity -> session, for per-user servers
}

type userConn struct {
	*conn
	lastUsed time.Time
}

func newServer(cfg ServerConfig, impl *mcp.Implementation, base http.RoundTripper, creds Credentials, logger *slog.Logger) *Server {
	logger = logger.With("upstream", cfg.Name)
	s := &Server{cfg: cfg, logger: logger, base: base, creds: creds, refresh: make(chan struct{}, 1), users: map[string]*userConn{}}
	s.client = mcp.NewClient(impl, &mcp.ClientOptions{
		Logger: logger,
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			s.requestRefresh()
		},
	})
	if !cfg.PerUser() {
		identity := ""
		var dynamic func(context.Context) (Credential, error)
		if cfg.Auth.Type == AuthOAuthClient {
			dynamic = func(ctx context.Context) (Credential, error) { return creds.Header(ctx, identity, cfg.Name) }
		}
		s.shared = s.newConn(identity, dynamic)
	}
	return s
}

// newConn creates a session holder whose requests carry the fixed headers plus, when
// dynamic is set, headers fetched for every request (so refreshed tokens apply at once).
func (s *Server) newConn(identity string, dynamic func(context.Context) (Credential, error)) *conn {
	t := &headerTransport{base: s.base, header: s.cfg.header(), dynamic: dynamic}
	if dynamic != nil {
		t.onUnauthorized = func(ctx context.Context, revision int64) { s.creds.Rejected(ctx, identity, s.cfg.Name, revision) }
	}
	return newConn(s.cfg.URL, s.client, &http.Client{
		Transport: t,
		// Never follow redirects: the transport would re-attach credentials to whatever
		// host, or plain-HTTP URL, the upstream redirects to.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
}

// connFor returns the session holder for a caller.
func (s *Server) connFor(identity string) *conn {
	if !s.cfg.PerUser() {
		return s.shared
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	uc, ok := s.users[identity]
	if !ok {
		uc = &userConn{conn: s.newConn(identity, func(ctx context.Context) (Credential, error) {
			return s.creds.Header(ctx, identity, s.cfg.Name)
		})}
		s.users[identity] = uc
	}
	uc.lastUsed = time.Now()
	return uc.conn
}

// evictIdle closes per-user sessions that have not been used for a while.
func (s *Server) evictIdle() {
	cutoff := time.Now().Add(-userConnIdle)
	s.mu.Lock()
	var idle []*conn
	for id, uc := range s.users {
		if uc.lastUsed.Before(cutoff) {
			idle = append(idle, uc.conn)
			delete(s.users, id)
		}
	}
	s.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}

// Name returns the configured server name.
func (s *Server) Name() string { return s.cfg.Name }

func (s *Server) requestRefresh() {
	select {
	case s.refresh <- struct{}{}:
	default: // a refresh of this server is already pending
	}
}

// ListTools fetches every page of the tool list as identity sees it. For per-user servers
// each user's list is fetched with their own credential and shown only to them, since
// it may name their private resources. Listing is read-only, so it is retried once on a
// fresh session if the old one was lost.
func (s *Server) ListTools(ctx context.Context, identity string) ([]*mcp.Tool, error) {
	if s.cfg.PerUser() {
		if _, err := s.creds.Header(ctx, identity, s.cfg.Name); err != nil {
			return nil, err
		}
	}
	return s.listWith(ctx, s.connFor(identity))
}

// activeIdentities lists users with an open session, whose tool lists are kept fresh.
func (s *Server) activeIdentities() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.users))
	for id := range s.users {
		ids = append(ids, id)
	}
	return ids
}

func (s *Server) listWith(ctx context.Context, c *conn) ([]*mcp.Tool, error) {
	tools, err := c.listTools(ctx)
	if sessionLost(err) {
		tools, err = c.listTools(ctx)
	}
	if err != nil && !errors.Is(err, ErrUnavailable) {
		err = fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return tools, err
}

// CallTool invokes tool for identity with raw JSON arguments, bounded by the server's timeout.
func (s *Server) CallTool(ctx context.Context, identity, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	timeout := s.cfg.timeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if s.cfg.PerUser() {
		_, err := s.creds.Header(ctx, identity, s.cfg.Name)
		if errors.Is(err, ErrNotConnected) {
			return nil, &NeedsConnection{Server: s.cfg.Name}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		if tool == ConnectTool {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{
				Text: "Your account for " + s.cfg.Name + " is already connected.",
			}}}, nil
		}
	}

	params := &mcp.CallToolParams{Name: tool}
	if len(args) > 0 {
		params.Arguments = args
	}
	c := s.connFor(identity)
	res, err := c.callTool(ctx, params)
	if err == nil {
		return res, nil
	}
	if s.cfg.PerUser() {
		// The upstream may have rejected the credential, which Rejected then removed.
		if _, herr := s.creds.Header(ctx, identity, s.cfg.Name); errors.Is(herr, ErrNotConnected) {
			c.drop(nil)
			return nil, &NeedsConnection{Server: s.cfg.Name}
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w after %s: %w", ErrTimeout, timeout, err)
	}
	if errors.Is(err, ErrUnavailable) {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Close ends every session.
func (s *Server) Close() {
	if s.shared != nil {
		s.shared.close()
	}
	s.mu.Lock()
	users := s.users
	s.users = map[string]*userConn{}
	s.mu.Unlock()
	for _, uc := range users {
		uc.close()
	}
}

// conn is one lazily opened MCP session that is reopened after the upstream drops it.
type conn struct {
	endpoint   string
	client     *mcp.Client
	httpClient *http.Client

	// gate (capacity 1) serializes connecting and guards session, while letting waiters
	// give up when their context ends instead of blocking behind a slow connect.
	gate    chan struct{}
	session *mcp.ClientSession
}

func newConn(endpoint string, client *mcp.Client, httpClient *http.Client) *conn {
	return &conn{endpoint: endpoint, client: client, httpClient: httpClient, gate: make(chan struct{}, 1)}
}

func (c *conn) lock(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *conn) unlock() { <-c.gate }

func (c *conn) get(ctx context.Context) (*mcp.ClientSession, error) {
	if err := c.lock(ctx); err != nil {
		return nil, err
	}
	defer c.unlock()
	if c.session != nil {
		return c.session, nil
	}
	cctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	cs, err := c.client.Connect(cctx, &mcp.StreamableClientTransport{Endpoint: c.endpoint, HTTPClient: c.httpClient}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	c.session = cs
	return cs, nil
}

// drop forgets cs (or whatever session is current, if cs is nil) so the next call
// reconnects. The session is closed in the background so the caller does not wait.
func (c *conn) drop(cs *mcp.ClientSession) {
	c.gate <- struct{}{}
	if cs == nil {
		cs = c.session
	}
	if c.session == cs {
		c.session = nil
	}
	c.unlock()
	if cs != nil {
		go cs.Close()
	}
}

func (c *conn) close() {
	c.gate <- struct{}{}
	cs := c.session
	c.session = nil
	c.unlock()
	if cs != nil {
		_ = cs.Close()
	}
}

// sessionLost reports whether err means the session is gone and must be reopened.
func sessionLost(err error) bool {
	return errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, mcp.ErrSessionMissing)
}

func (c *conn) listTools(ctx context.Context) ([]*mcp.Tool, error) {
	cs, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	var tools []*mcp.Tool
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			if sessionLost(err) {
				c.drop(cs)
			}
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, nil
}

func (c *conn) callTool(ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	for attempt := 0; ; attempt++ {
		cs, err := c.get(ctx)
		if err != nil {
			return nil, err
		}
		res, err := cs.CallTool(ctx, params)
		if err == nil {
			return res, nil
		}
		if sessionLost(err) {
			c.drop(cs)
			// A missing session means the upstream never ran the call, so one retry is safe.
			if errors.Is(err, mcp.ErrSessionMissing) && attempt == 0 {
				continue
			}
		}
		return nil, err
	}
}

// headerTransport adds headers to every request and bounds session cleanup.
type headerTransport struct {
	base   http.RoundTripper
	header http.Header
	// dynamic, if set, supplies credentials per request.
	dynamic func(context.Context) (Credential, error)
	// onUnauthorized runs when the upstream answers 401 to a dynamic credential.
	onUnauthorized func(ctx context.Context, revision int64)
}

func (t *headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := r.Context(), context.CancelFunc(func() {})
	if r.Method == http.MethodDelete {
		ctx, cancel = context.WithTimeout(ctx, cleanupTimeout)
	}
	r = r.Clone(ctx)
	for k, v := range t.header {
		r.Header[k] = v
	}
	var revision int64
	if t.dynamic != nil {
		c, err := t.dynamic(ctx)
		if err != nil {
			cancel()
			return nil, err
		}
		for k, v := range c.Header {
			r.Header[k] = v
		}
		revision = c.Revision
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && t.onUnauthorized != nil {
		t.onUnauthorized(ctx, revision)
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}

// cancelOnClose releases a request's timeout once its response body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
