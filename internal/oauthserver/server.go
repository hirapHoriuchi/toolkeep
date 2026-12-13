// Package oauthserver is the OAuth 2.1 authorization server MCP clients use to connect,
// as the MCP authorization specification requires: protected-resource and
// authorization-server metadata, client registration (CIMD and dynamic registration),
// the authorization-code flow with PKCE, rotating refresh tokens and revocation.
package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

// Token lifetimes.
const (
	codeTTL         = 5 * time.Minute
	accessTokenTTL  = time.Hour
	refreshTokenTTL = 30 * 24 * time.Hour
	maxRequestBytes = 64 << 10
)

// Scope is the single scope the gateway grants: use the tools you are allowed to use.
const Scope = "mcp"

// Options configures the Server.
type Options struct {
	Store     *store.Store
	UI        *ui.Renderer
	Auth      *webauth.Service
	PublicURL *url.URL
	// MCPPath is the path of the protected MCP endpoint, e.g. "/mcp".
	MCPPath string
	Logger  *slog.Logger
	// HTTPClient fetches client metadata documents. Nil uses a client that refuses
	// private addresses (see NewFetchClient).
	HTTPClient *http.Client
	// Audit records grants of access to MCP clients; nil records nothing.
	Audit *audit.Recorder
	// PersonalTokens verifies the personal access tokens users create for clients that
	// cannot sign in with OAuth; nil accepts OAuth access tokens only.
	PersonalTokens PersonalTokens
}

// PersonalTokens verifies personal access tokens (see package tokens).
type PersonalTokens interface {
	// Owns reports whether token has the form of a personal access token.
	Owns(token string) bool
	// Verify returns the token's owner, or auth.ErrInvalidToken.
	Verify(ctx context.Context, token string) (*auth.TokenInfo, error)
}

// Server serves the OAuth endpoints and verifies access tokens for the MCP endpoint.
type Server struct {
	opts     Options
	issuer   string
	resource string
	fetch    *http.Client
	register *limiter
}

// New creates the Server.
func New(opts Options) *Server {
	if opts.HTTPClient == nil {
		opts.HTTPClient = NewFetchClient()
	}
	issuer := opts.PublicURL.String()
	return &Server{
		opts:     opts,
		issuer:   issuer,
		resource: issuer + opts.MCPPath,
		fetch:    opts.HTTPClient,
		register: newLimiter(registrationsPerHour, time.Hour),
	}
}

// Resource is the URL of the protected MCP endpoint (the OAuth resource indicator).
func (s *Server) Resource() string { return s.resource }

// ResourceMetadataURL is advertised in WWW-Authenticate when a token is missing.
func (s *Server) ResourceMetadataURL() string {
	return s.issuer + "/.well-known/oauth-protected-resource" + s.opts.MCPPath
}

// Routes registers the OAuth endpoints on mux.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource"+s.opts.MCPPath, s.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.serverMetadata)
	mux.HandleFunc("POST /oauth/register", s.registerClient)
	mux.HandleFunc("GET /oauth/authorize", s.authorize)
	mux.HandleFunc("POST /oauth/authorize", s.authorize)
	mux.HandleFunc("POST /oauth/token", s.token)
	mux.HandleFunc("POST /oauth/revoke", s.revoke)
	for _, p := range []string{"/oauth/register", "/oauth/token", "/oauth/revoke"} {
		mux.HandleFunc("OPTIONS "+p, preflight)
	}
}

func cors(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
}

func preflight(w http.ResponseWriter, _ *http.Request) {
	cors(w)
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	cors(w)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) resourceMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.resource,
		"authorization_servers":    []string{s.issuer},
		"scopes_supported":         []string{Scope},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Toolkeep",
	})
}

func (s *Server) serverMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + "/oauth/authorize",
		"token_endpoint":                                 s.issuer + "/oauth/token",
		"registration_endpoint":                          s.issuer + "/oauth/register",
		"revocation_endpoint":                            s.issuer + "/oauth/revoke",
		"scopes_supported":                               []string{Scope},
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	})
}

// Verify checks an access token or personal access token for the MCP endpoint. It reads
// the database every time (one indexed lookup), so disabling a user or revoking a grant
// or token takes effect on the very next request, on every replica.
func (s *Server) Verify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	if p := s.opts.PersonalTokens; p != nil && p.Owns(token) {
		info, err := p.Verify(ctx, token)
		// An OAuth access token can begin with the prefix too (one in 2^24), so a
		// token that is not a valid personal token is still tried as one below.
		if !errors.Is(err, auth.ErrInvalidToken) {
			return info, err
		}
	}
	t, err := s.opts.Store.LookupAccessToken(ctx, secret.Hash(token))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, auth.ErrInvalidToken
	case err != nil:
		return nil, err
	case t.Resource != s.resource:
		// A token minted for another resource must not be replayed here.
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: t.UserID, Expiration: t.ExpiresAt, Scopes: strings.Fields(t.Scope)}, nil
}

// Protect wraps the MCP handler so every request needs a valid access token. The
// verified user ID becomes TokenInfo.UserID, which the SDK also uses to bind sessions
// to their owner.
func (s *Server) Protect(h http.Handler) http.Handler {
	return auth.RequireBearerToken(s.Verify, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: s.ResourceMetadataURL(),
		Scopes:              []string{Scope},
	})(h)
}

// Identity returns the user a protected request belongs to.
func Identity(r *http.Request) string {
	if info := auth.TokenInfoFromContext(r.Context()); info != nil {
		return info.UserID
	}
	return ""
}
