package connections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
)

// discoveryTTL bounds how long discovered authorization-server metadata is reused.
const discoveryTTL = time.Hour

// serverMeta is the part of RFC 8414 authorization-server metadata the gateway uses.
type serverMeta struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	RegistrationEndpoint  string `json:"registration_endpoint"`
	// IssParameter says authorization responses carry iss (RFC 9207).
	IssParameter bool `json:"authorization_response_iss_parameter_supported"`
}

// resourceMeta is the part of RFC 9728 protected-resource metadata the gateway uses.
type resourceMeta struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

// oauthClient is how the gateway talks OAuth to one upstream's authorization server.
type oauthClient struct {
	meta         *serverMeta
	clientID     string
	clientSecret string
	fetched      time.Time
	key          string // configKey of the settings it was discovered with
}

// discover finds the upstream's authorization server, as MCP clients do: from the
// server's protected-resource metadata, unless an issuer is configured.
func (s *Service) discover(ctx context.Context, cfg upstream.ServerConfig) (*oauthClient, error) {
	key := configKey(cfg)
	s.mu.Lock()
	c, ok := s.oauth[cfg.Name]
	s.mu.Unlock()
	if ok && c.key == key && time.Since(c.fetched) < discoveryTTL {
		return c, nil
	}
	// Plain http is accepted only when the administrator configured an http upstream.
	insecure := strings.HasPrefix(cfg.URL, "http://")

	issuer := cfg.Auth.AuthorizationServer
	if issuer == "" {
		var prm resourceMeta
		var err error
		for _, u := range wellKnown(cfg.URL, "oauth-protected-resource") {
			if err = s.getJSON(ctx, u, insecure, &prm); err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("discovering the authorization server of %s: %w", cfg.Name, err)
		}
		if strings.TrimRight(prm.Resource, "/") != strings.TrimRight(cfg.URL, "/") {
			return nil, fmt.Errorf("%s: protected-resource metadata names resource %q", cfg.Name, prm.Resource)
		}
		if len(prm.AuthorizationServers) == 0 {
			return nil, fmt.Errorf("%s names no authorization server", cfg.Name)
		}
		issuer = prm.AuthorizationServers[0]
	}

	var meta serverMeta
	var err error
	// RFC 8414 inserts the well-known segment before the issuer path; OpenID Connect
	// Discovery appends it after the issuer path.
	candidates := append(wellKnown(issuer, "oauth-authorization-server"), strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration")
	for _, u := range candidates {
		if err = s.getJSON(ctx, u, insecure, &meta); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("reading authorization server metadata of %s: %w", issuer, err)
	}
	// RFC 8414 §3.3: the metadata must be about the issuer we asked for.
	if strings.TrimRight(meta.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, fmt.Errorf("%s: metadata names issuer %q", issuer, meta.Issuer)
	}
	for _, e := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint, meta.RegistrationEndpoint} {
		if e != "" && !allowedURL(e, insecure) {
			return nil, fmt.Errorf("%s: endpoint %q must use https", issuer, e)
		}
	}
	if meta.AuthorizationEndpoint == "" || meta.TokenEndpoint == "" {
		return nil, fmt.Errorf("%s: metadata lacks authorization or token endpoint", issuer)
	}

	c = &oauthClient{meta: &meta, fetched: time.Now(), key: key, clientID: cfg.Auth.ClientID, clientSecret: cfg.Auth.ClientSecret()}
	if c.clientID == "" && cfg.Auth.Type == upstream.AuthOAuthUser {
		if err := s.register(ctx, cfg, issuer, c); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	s.oauth[cfg.Name] = c
	s.mu.Unlock()
	return c, nil
}

// register reuses or creates the gateway's dynamic registration at the upstream.
func (s *Service) register(ctx context.Context, cfg upstream.ServerConfig, issuer string, c *oauthClient) error {
	stored, err := s.opts.Store.UpstreamClient(ctx, cfg.Name, issuer)
	if err == nil {
		c.clientID = stored.ClientID
		if stored.ClientSecret != nil {
			plain, err := s.opts.Box.Open(stored.ClientSecret, []byte("upstream-client:"+cfg.Name))
			if err != nil {
				return err
			}
			c.clientSecret = string(plain)
		}
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if c.meta.RegistrationEndpoint == "" {
		return fmt.Errorf("%s supports no dynamic client registration; configure auth.clientId", cfg.Name)
	}
	resp, err := oauthex.RegisterClient(ctx, c.meta.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
		ClientName:              "Toolkeep (" + s.opts.PublicURL.Host + ")",
		RedirectURIs:            []string{s.callbackURL(cfg.Name)},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}, s.opts.HTTPClient)
	if err != nil {
		return fmt.Errorf("registering with %s: %w", cfg.Name, err)
	}
	rec := store.UpstreamClient{Server: cfg.Name, Issuer: issuer, ClientID: resp.ClientID}
	if resp.ClientSecret != "" {
		rec.ClientSecret = s.opts.Box.Seal([]byte(resp.ClientSecret), []byte("upstream-client:"+cfg.Name))
	}
	saved, err := s.opts.Store.SaveUpstreamClient(ctx, rec, cfg.Generation)
	if err != nil {
		return err
	}
	if saved.ClientID != rec.ClientID {
		// Another replica registered first; use its registration.
		c.clientID, c.clientSecret = saved.ClientID, ""
		if saved.ClientSecret != nil {
			plain, err := s.opts.Box.Open(saved.ClientSecret, []byte("upstream-client:"+cfg.Name))
			if err != nil {
				return err
			}
			c.clientSecret = string(plain)
		}
		return nil
	}
	c.clientID, c.clientSecret = resp.ClientID, resp.ClientSecret
	s.opts.Logger.Info("registered with upstream authorization server", "upstream", cfg.Name, "issuer", issuer)
	return nil
}

// oauthConfig is the authorization-code configuration for an oauth_user server.
func (s *Service) oauthConfig(ctx context.Context, cfg upstream.ServerConfig) (*oauth2.Config, error) {
	c, err := s.discover(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &oauth2.Config{
		ClientID:     c.clientID,
		ClientSecret: c.clientSecret,
		Endpoint:     oauth2.Endpoint{AuthURL: c.meta.AuthorizationEndpoint, TokenURL: c.meta.TokenEndpoint},
		RedirectURL:  s.callbackURL(cfg.Name),
		Scopes:       cfg.Auth.Scopes,
	}, nil
}

// maxMetadataBytes bounds a metadata document.
const maxMetadataBytes = 1 << 20

// getJSON fetches a metadata document. Redirects are not followed.
func (s *Service) getJSON(ctx context.Context, u string, insecure bool, v any) error {
	if !allowedURL(u, insecure) {
		return fmt.Errorf("%s: must use https", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	client := *s.opts.HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(v)
}

func allowedURL(raw string, insecure bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (insecure && u.Scheme == "http"))
}

// wellKnown returns the metadata URLs to try for a resource or issuer URL: the
// path-suffixed form first (RFC 8414 §3, RFC 9728 §3.1), then the root.
func wellKnown(raw, name string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	base := u.Scheme + "://" + u.Host + "/.well-known/" + name
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		return []string{base}
	}
	return []string{base + path, base}
}
