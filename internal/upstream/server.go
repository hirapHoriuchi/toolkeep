package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Timeouts for session management with upstream servers.
const (
	connectTimeout = 10 * time.Second
	// cleanupTimeout bounds the DELETE that ends a session, so an unresponsive upstream
	// cannot stall the caller that dropped the session.
	cleanupTimeout = 5 * time.Second
)

// Errors returned by CallTool, so callers can explain failures to users.
var (
	ErrTimeout       = errors.New("upstream did not respond in time")
	ErrUnavailable   = errors.New("upstream is unavailable")
	ErrUnknownServer = errors.New("unknown upstream server")
)

// Server is one upstream MCP server.
type Server struct {
	cfg     ServerConfig
	logger  *slog.Logger
	shared  *conn
	refresh chan struct{} // capacity 1: a pending tool-list refresh for this server
}

func newServer(cfg ServerConfig, impl *mcp.Implementation, base http.RoundTripper, logger *slog.Logger) *Server {
	logger = logger.With("upstream", cfg.Name)
	s := &Server{cfg: cfg, logger: logger, refresh: make(chan struct{}, 1)}
	client := mcp.NewClient(impl, &mcp.ClientOptions{
		Logger: logger,
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			s.requestRefresh()
		},
	})
	s.shared = newConn(cfg.URL, client, &http.Client{
		Transport: headerTransport{base: base, header: cfg.header()},
		// Never follow redirects: the transport would re-attach credentials to whatever
		// host, or plain-HTTP URL, the upstream redirects to.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	return s
}

// Name returns the configured server name.
func (s *Server) Name() string { return s.cfg.Name }

func (s *Server) requestRefresh() {
	select {
	case s.refresh <- struct{}{}:
	default: // a refresh of this server is already pending
	}
}

// ListTools fetches every page of the upstream's tool list. Listing is read-only, so it
// is retried once on a fresh session if the old one was lost.
func (s *Server) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	tools, err := s.shared.listTools(ctx)
	if sessionLost(err) {
		tools, err = s.shared.listTools(ctx)
	}
	if err != nil && !errors.Is(err, ErrUnavailable) {
		err = fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return tools, err
}

// CallTool invokes tool with raw JSON arguments, bounded by the server's timeout.
func (s *Server) CallTool(ctx context.Context, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	timeout := s.cfg.timeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	params := &mcp.CallToolParams{Name: tool}
	if len(args) > 0 {
		params.Arguments = args
	}
	res, err := s.shared.callTool(ctx, params)
	if err == nil {
		return res, nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w after %s: %w", ErrTimeout, timeout, err)
	}
	if errors.Is(err, ErrUnavailable) {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Close ends the session, if any.
func (s *Server) Close() { s.shared.close() }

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

// drop forgets cs so the next call reconnects, unless it was already replaced. The
// session is closed in the background so the caller does not wait for the upstream.
func (c *conn) drop(cs *mcp.ClientSession) {
	c.gate <- struct{}{}
	if c.session == cs {
		c.session = nil
	}
	c.unlock()
	go cs.Close()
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

// headerTransport adds fixed headers to every request and bounds session cleanup.
type headerTransport struct {
	base   http.RoundTripper
	header http.Header
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := r.Context(), context.CancelFunc(func() {})
	if r.Method == http.MethodDelete {
		ctx, cancel = context.WithTimeout(ctx, cleanupTimeout)
	}
	r = r.Clone(ctx)
	for k, v := range t.header {
		r.Header[k] = v
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		cancel()
		return nil, err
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
