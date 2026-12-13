// Package connections manages users' own credentials for upstream servers: connecting
// an account with OAuth, entering personal API keys, refreshing and revoking tokens, and
// the settings page where users see and remove their connections.
package connections

import (
	"context"
	"crypto/sha256"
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

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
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
	// Audit records connections and disconnections; nil records nothing.
	Audit *audit.Recorder
}

// Servers is the upstream registry the service works with (an *upstream.Pool).
type Servers interface {
	Configs() []upstream.ServerConfig
	Config(name string) (upstream.ServerConfig, bool)
	RefreshUser(identity string)
}

// Service implements upstream.Credentials and serves the settings page.
type Service struct {
	opts    Options
	servers Servers
	// visible reports whether a user may use any tool of a server, so the settings page
	// lists only servers that matter to them.
	visible func(userID, server string) bool

	// Both caches are per server and remember the configuration they were built from
	// (configKey), so an edited server is never served from its old settings.
	mu      sync.Mutex
	oauth   map[string]*oauthClient // server -> discovered client configuration
	clients map[string]sharedToken  // server -> shared client-credentials tokens
}

type sharedToken struct {
	key string
	ts  oauth2.TokenSource
}

// configKey fingerprints the settings that OAuth state depends on.
func configKey(cfg upstream.ServerConfig) string {
	data, _ := json.Marshal([]any{cfg.URL, cfg.Auth, cfg.Auth.ClientSecret()})
	sum := sha256.Sum256(data)
	return string(sum[:])
}

// New creates the Service.
func New(opts Options) *Service {
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	// Never follow redirects in OAuth traffic: a redirecting token endpoint would get the
	// code, verifier, refresh token or client secret re-sent to another host.
	client := *opts.HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	opts.HTTPClient = &client
	return &Service{opts: opts, oauth: map[string]*oauthClient{}, clients: map[string]sharedToken{}}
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

// callbackURL is per server, so a code can only come back to the flow of the server it
// was meant for (defending against mix-up between authorization servers).
func (s *Service) callbackURL(server string) string {
	return s.opts.PublicURL.String() + "/connections/" + url.PathEscape(server) + "/callback"
}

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
func (s *Service) Header(ctx context.Context, identity, server string) (upstream.Credential, error) {
	cfg, ok := s.servers.Config(server)
	if !ok {
		return upstream.Credential{}, upstream.ErrUnknownServer
	}
	switch cfg.Auth.Type {
	case upstream.AuthOAuthClient:
		h, err := s.clientCredentials(ctx, cfg)
		return upstream.Credential{Header: h}, err
	case upstream.AuthOAuthUser:
		tok, rev, err := s.userToken(ctx, cfg, identity)
		if err != nil {
			return upstream.Credential{}, err
		}
		return upstream.Credential{Header: http.Header{"Authorization": {"Bearer " + tok.AccessToken}}, Revision: rev}, nil
	case upstream.AuthUserHeaders:
		c, err := s.opts.Store.Connection(ctx, identity, server)
		if errors.Is(err, store.ErrNotFound) {
			return upstream.Credential{}, upstream.ErrNotConnected
		} else if err != nil {
			return upstream.Credential{}, err
		}
		var values map[string]string
		if err := s.open(c, &values); err != nil {
			return upstream.Credential{}, err
		}
		h := http.Header{}
		for _, f := range cfg.Auth.Fields {
			if v := values[f.Header]; v != "" {
				h.Set(f.Header, v)
			}
		}
		return upstream.Credential{Header: h, Revision: c.Revision}, nil
	default:
		return upstream.Credential{}, upstream.ErrNotConnected
	}
}

// Rejected implements upstream.Credentials: the upstream refused the credential, so it
// is forgotten (unless it was replaced meanwhile) and the user is asked to connect again.
func (s *Service) Rejected(ctx context.Context, identity, server string, revision int64) {
	if identity == "" {
		s.mu.Lock()
		delete(s.clients, server) // fetch a new client-credentials token next time
		s.mu.Unlock()
		return
	}
	s.opts.Logger.Info("upstream rejected a user's credential; removing it", "upstream", server, "user", identity)
	if err := s.opts.Store.DeleteConnectionRevision(context.WithoutCancel(ctx), identity, server, revision); err != nil {
		s.opts.Logger.Warn("removing rejected credential failed", "err", err)
	}
}

// userToken returns a valid OAuth token for the user and its revision, refreshing it
// when it is about to expire. The refresh holds a row lock, so concurrent calls and
// replicas refresh once. Only an invalid_grant answer discards the credential; transient
// failures keep it for the next attempt.
func (s *Service) userToken(ctx context.Context, cfg upstream.ServerConfig, userID string) (*oauth2.Token, int64, error) {
	c, err := s.opts.Store.Connection(ctx, userID, cfg.Name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, 0, upstream.ErrNotConnected
	} else if err != nil {
		return nil, 0, err
	}
	var tok oauth2.Token
	if err := s.open(c, &tok); err != nil {
		return nil, 0, err
	}
	if fresh(&tok) {
		return &tok, c.Revision, nil
	}
	if tok.RefreshToken == "" {
		_ = s.opts.Store.DeleteConnectionRevision(ctx, userID, cfg.Name, c.Revision)
		return nil, 0, upstream.ErrNotConnected
	}
	conf, err := s.oauthConfig(ctx, cfg)
	if err != nil {
		return nil, 0, err
	}
	var refreshed oauth2.Token
	saved, err := s.opts.Store.UpdateConnection(ctx, userID, cfg.Name, func(cur store.Connection) (*store.Connection, error) {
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
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.ErrorCode == "invalid_grant" {
			s.opts.Logger.Info("upstream refused the refresh token; asking the user to reconnect", "upstream", cfg.Name)
			return nil, store.ErrDeleteConnection
		}
		if err != nil {
			return nil, fmt.Errorf("refreshing token for %s: %w", cfg.Name, err)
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
	if errors.Is(err, store.ErrNotFound) {
		return nil, 0, upstream.ErrNotConnected
	}
	if err != nil {
		return nil, 0, err
	}
	return &refreshed, saved.Revision, nil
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
	key := configKey(cfg)
	s.mu.Lock()
	cached, ok := s.clients[cfg.Name]
	s.mu.Unlock()
	ts := cached.ts
	if !ok || cached.key != key {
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
		s.clients[cfg.Name] = sharedToken{key: key, ts: ts}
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
