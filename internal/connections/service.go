// Package connections manages users' own credentials for upstream servers: connecting
// an account with OAuth, entering personal API keys, refreshing and revoking tokens, and
// the settings page where users see and remove their connections.
package connections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"drawbridge/internal/secret"
	"drawbridge/internal/store"
	"drawbridge/internal/ui"
	"drawbridge/internal/upstream"
	"drawbridge/internal/webauth"
)

// refreshMargin renews a token this long before it expires.
const refreshMargin = time.Minute

// Options configures the Service.
type Options struct {
	Store     *store.Store
	Box       *secret.Box
	Auth      *webauth.Service
	UI        *ui.Renderer
	PublicURL *url.URL
	// MCPURL is the gateway's MCP endpoint, shown in client setup instructions.
	MCPURL string
	Logger *slog.Logger
	// HTTPClient reaches upstream authorization servers; it should honour the proxy.
	HTTPClient *http.Client
}

// Servers is the upstream registry the service works with (an *upstream.Pool).
type Servers interface {
	Configs() []upstream.ServerConfig
	Config(name string) (upstream.ServerConfig, bool)
	RequestRefresh(name string)
}

// Service implements upstream.Credentials and serves the settings page.
type Service struct {
	opts    Options
	servers Servers
	// visible reports whether a user may use any tool of a server, so the settings page
	// lists only servers that matter to them.
	visible func(userID, server string) bool

	mu      sync.Mutex
	oauth   map[string]*oauthClient       // server -> discovered client configuration
	clients map[string]oauth2.TokenSource // server -> shared client-credentials tokens
}

// New creates the Service.
func New(opts Options) *Service {
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	return &Service{opts: opts, oauth: map[string]*oauthClient{}, clients: map[string]oauth2.TokenSource{}}
}

// SetServers connects the service to the upstream pool. The pool needs the service as
// its credential source, so the two are wired after both exist.
func (s *Service) SetServers(servers Servers) { s.servers = servers }

// SetVisible sets the filter for the settings page.
func (s *Service) SetVisible(f func(userID, server string) bool) { s.visible = f }

// ConnectURL is the page where a user connects their account for server.
func (s *Service) ConnectURL(server string) string {
	return s.opts.PublicURL.String() + "/connections/" + url.PathEscape(server) + "/connect"
}

func (s *Service) callbackURL() string { return s.opts.PublicURL.String() + "/connections/callback" }

// sealing binds every stored credential to its user and server.
func additional(userID, server string) []byte { return []byte("connection:" + userID + ":" + server) }

func (s *Service) seal(userID, server string, v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return s.opts.Box.Seal(data, additional(userID, server)), nil
}

func (s *Service) open(c store.Connection, v any) error {
	data, err := s.opts.Box.Open(c.Secret, additional(c.UserID, c.Server))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// Header implements upstream.Credentials.
func (s *Service) Header(ctx context.Context, identity, server string) (http.Header, error) {
	cfg, ok := s.servers.Config(server)
	if !ok {
		return nil, upstream.ErrUnknownServer
	}
	switch cfg.Auth.Type {
	case upstream.AuthOAuthClient:
		return s.clientCredentials(ctx, cfg)
	case upstream.AuthOAuthUser:
		tok, err := s.userToken(ctx, cfg, identity)
		if err != nil {
			return nil, err
		}
		return http.Header{"Authorization": {"Bearer " + tok.AccessToken}}, nil
	case upstream.AuthUserHeaders:
		c, err := s.opts.Store.Connection(ctx, identity, server)
		if errors.Is(err, store.ErrNotFound) {
			return nil, upstream.ErrNotConnected
		} else if err != nil {
			return nil, err
		}
		var values map[string]string
		if err := s.open(c, &values); err != nil {
			return nil, err
		}
		h := http.Header{}
		for _, f := range cfg.Auth.Fields {
			if v := values[f.Header]; v != "" {
				h.Set(f.Header, v)
			}
		}
		return h, nil
	default:
		return nil, upstream.ErrNotConnected
	}
}

// Listers implements upstream.Credentials.
func (s *Service) Listers(ctx context.Context, server string, limit int) ([]string, error) {
	return s.opts.Store.RecentConnectionUsers(ctx, server, limit)
}

// Rejected implements upstream.Credentials: the upstream refused the credential, so it
// is forgotten and the user is asked to connect again.
func (s *Service) Rejected(ctx context.Context, identity, server string) {
	if identity == "" {
		s.mu.Lock()
		delete(s.clients, server) // fetch a new client-credentials token next time
		s.mu.Unlock()
		return
	}
	s.opts.Logger.Info("upstream rejected a user's credential; removing it", "upstream", server, "user", identity)
	if err := s.opts.Store.DeleteConnection(context.WithoutCancel(ctx), identity, server); err != nil {
		s.opts.Logger.Warn("removing rejected credential failed", "err", err)
	}
}

// userToken returns a valid OAuth token for the user, refreshing it when it is about to
// expire. The refresh holds a row lock, so concurrent calls and replicas refresh once.
func (s *Service) userToken(ctx context.Context, cfg upstream.ServerConfig, userID string) (*oauth2.Token, error) {
	c, err := s.opts.Store.Connection(ctx, userID, cfg.Name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, upstream.ErrNotConnected
	} else if err != nil {
		return nil, err
	}
	var tok oauth2.Token
	if err := s.open(c, &tok); err != nil {
		return nil, err
	}
	if fresh(&tok) {
		return &tok, nil
	}
	if tok.RefreshToken == "" {
		_ = s.opts.Store.DeleteConnection(ctx, userID, cfg.Name)
		return nil, upstream.ErrNotConnected
	}
	conf, err := s.oauthConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var refreshed oauth2.Token
	_, err = s.opts.Store.UpdateConnection(ctx, userID, cfg.Name, func(cur store.Connection) (*store.Connection, error) {
		var t oauth2.Token
		if err := s.open(cur, &t); err != nil {
			return nil, err
		}
		if fresh(&t) { // another caller refreshed while we waited for the lock
			refreshed = t
			return nil, nil
		}
		hctx := context.WithValue(ctx, oauth2.HTTPClient, s.opts.HTTPClient)
		next, err := conf.TokenSource(hctx, &oauth2.Token{RefreshToken: t.RefreshToken}).Token()
		if err != nil {
			return nil, fmt.Errorf("%w: refreshing token: %w", upstream.ErrNotConnected, err)
		}
		if next.RefreshToken == "" {
			next.RefreshToken = t.RefreshToken // the server kept the old refresh token
		}
		sealed, err := s.seal(userID, cfg.Name, next)
		if err != nil {
			return nil, err
		}
		refreshed = *next
		return &store.Connection{Secret: sealed, ExpiresAt: expiry(next)}, nil
	})
	if errors.Is(err, upstream.ErrNotConnected) {
		s.opts.Logger.Info("refreshing a user's upstream token failed; asking them to reconnect", "upstream", cfg.Name, "err", err)
		_ = s.opts.Store.DeleteConnection(ctx, userID, cfg.Name)
		return nil, upstream.ErrNotConnected
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, upstream.ErrNotConnected
	}
	if err != nil {
		return nil, err
	}
	return &refreshed, nil
}

func fresh(t *oauth2.Token) bool {
	return t.AccessToken != "" && (t.Expiry.IsZero() || time.Until(t.Expiry) > refreshMargin)
}

func expiry(t *oauth2.Token) *time.Time {
	if t.Expiry.IsZero() {
		return nil
	}
	e := t.Expiry
	return &e
}

// clientCredentials returns the shared token for an oauth_client server.
func (s *Service) clientCredentials(ctx context.Context, cfg upstream.ServerConfig) (http.Header, error) {
	s.mu.Lock()
	ts, ok := s.clients[cfg.Name]
	s.mu.Unlock()
	if !ok {
		client, err := s.discover(ctx, cfg)
		if err != nil {
			return nil, err
		}
		cc := &clientcredentials.Config{
			ClientID: cfg.Auth.ClientID, ClientSecret: cfg.Auth.ClientSecret(),
			TokenURL: client.meta.TokenEndpoint, Scopes: cfg.Auth.Scopes,
			EndpointParams: url.Values{"resource": {cfg.URL}},
		}
		ts = oauth2.ReuseTokenSource(nil, cc.TokenSource(context.WithValue(context.Background(), oauth2.HTTPClient, s.opts.HTTPClient)))
		s.mu.Lock()
		s.clients[cfg.Name] = ts
		s.mu.Unlock()
	}
	tok, err := ts.Token()
	if err != nil {
		s.mu.Lock()
		delete(s.clients, cfg.Name)
		s.mu.Unlock()
		return nil, fmt.Errorf("client credentials for %s: %w", cfg.Name, err)
	}
	return http.Header{"Authorization": {"Bearer " + tok.AccessToken}}, nil
}
