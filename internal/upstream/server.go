package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connectTimeout bounds establishing a session with an upstream server.
const connectTimeout = 10 * time.Second

// Errors returned by CallTool, so callers can explain failures to users.
var (
	ErrTimeout       = errors.New("upstream did not respond in time")
	ErrUnavailable   = errors.New("upstream is unavailable")
	ErrUnknownServer = errors.New("unknown upstream server")
)

// Server is a shared connection to one upstream MCP server. Sessions are opened lazily
// and reopened after the upstream drops them.
type Server struct {
	cfg        ServerConfig
	client     *mcp.Client
	httpClient *http.Client
	logger     *slog.Logger

	mu      sync.Mutex
	session *mcp.ClientSession
}

func newServer(cfg ServerConfig, impl *mcp.Implementation, base http.RoundTripper, logger *slog.Logger, onToolsChanged func(string)) *Server {
	logger = logger.With("upstream", cfg.Name)
	return &Server{
		cfg: cfg,
		client: mcp.NewClient(impl, &mcp.ClientOptions{
			Logger: logger,
			ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
				onToolsChanged(cfg.Name)
			},
		}),
		httpClient: &http.Client{Transport: headerTransport{base: base, header: cfg.header()}},
		logger:     logger,
	}
}

// Name returns the configured server name.
func (s *Server) Name() string { return s.cfg.Name }

func (s *Server) connect(ctx context.Context) (*mcp.ClientSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil {
		return s.session, nil
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	cs, err := s.client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   s.cfg.URL,
		HTTPClient: s.httpClient,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	s.session = cs
	return cs, nil
}

// drop forgets cs so the next call reconnects, unless another caller already replaced it.
func (s *Server) drop(cs *mcp.ClientSession) {
	s.mu.Lock()
	if s.session == cs {
		s.session = nil
	}
	s.mu.Unlock()
	_ = cs.Close()
}

// sessionLost reports whether err means the session is gone and must be reopened.
func sessionLost(err error) bool {
	return errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, mcp.ErrSessionMissing)
}

// ListTools fetches every page of the upstream's tool list. Listing is read-only, so it
// is retried once on a fresh session if the old one was lost.
func (s *Server) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	tools, err := s.listOnce(ctx)
	if sessionLost(err) {
		tools, err = s.listOnce(ctx)
	}
	if err != nil && !errors.Is(err, ErrUnavailable) {
		err = fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return tools, err
}

func (s *Server) listOnce(ctx context.Context) ([]*mcp.Tool, error) {
	cs, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	var tools []*mcp.Tool
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			if sessionLost(err) {
				s.drop(cs)
			}
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, nil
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

	for attempt := 0; ; attempt++ {
		cs, err := s.connect(ctx)
		if err != nil {
			return nil, s.wrap(ctx, err, timeout)
		}
		res, err := cs.CallTool(ctx, params)
		if err == nil {
			return res, nil
		}
		// A missing session means the upstream never ran the call, so one retry is safe.
		if errors.Is(err, mcp.ErrSessionMissing) && attempt == 0 {
			s.drop(cs)
			continue
		}
		if sessionLost(err) {
			s.drop(cs)
		}
		return nil, s.wrap(ctx, err, timeout)
	}
}

func (s *Server) wrap(ctx context.Context, err error, timeout time.Duration) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w after %s: %w", ErrTimeout, timeout, err)
	}
	if errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Close ends the current session, if any.
func (s *Server) Close() {
	s.mu.Lock()
	cs := s.session
	s.session = nil
	s.mu.Unlock()
	if cs != nil {
		_ = cs.Close()
	}
}

// headerTransport adds fixed headers to every request.
type headerTransport struct {
	base   http.RoundTripper
	header http.Header
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if len(t.header) == 0 {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	for k, v := range t.header {
		r.Header[k] = v
	}
	return t.base.RoundTrip(r)
}
