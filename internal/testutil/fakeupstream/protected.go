package fakeupstream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Paths of the protected endpoints served by Protected.
const (
	OAuthPath = "/mcp-oauth" // needs a token from the built-in authorization server
	KeyPath   = "/mcp-key"   // needs an X-Api-Key header
)

type grant struct {
	subject, clientID, redirect, challenge string
}

type token struct {
	subject string
	expires time.Time
}

// Protected is a fake upstream that requires per-user credentials, with its own fake
// OAuth authorization server (discovery, dynamic registration, PKCE, refresh). Every
// authorization creates a new upstream identity, so tests can tell users apart.
type Protected struct {
	issuer string

	mu       sync.Mutex
	clients  map[string]bool
	codes    map[string]grant
	access   map[string]token
	refresh  map[string]string // refresh token -> subject
	subjects int
}

// NewProtected creates the fake; issuer is the URL it is served at.
func NewProtected(issuer string) *Protected {
	return &Protected{issuer: strings.TrimRight(issuer, "/"), clients: map[string]bool{},
		codes: map[string]grant{}, access: map[string]token{}, refresh: map[string]string{}}
}

type subjectKey struct{}

// Handler serves the protected MCP endpoints and the authorization server.
func (p *Protected) Handler() http.Handler {
	mux := http.NewServeMux()
	whoami := func() *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "fake-protected", Version: "test"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "whoami", Description: "Returns who the upstream thinks you are."},
			func(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
				who := ""
				if req.Extra != nil && req.Extra.Header != nil {
					who = req.Extra.Header.Get("X-Fake-Subject")
				}
				return text(who), nil, nil
			})
		return s
	}
	oauthSrv, keySrv := whoami(), whoami()
	oauthMCP := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return oauthSrv }, nil)
	keyMCP := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return keySrv }, nil)

	mux.HandleFunc(OAuthPath, func(w http.ResponseWriter, r *http.Request) {
		subject, ok := p.check(r.Header.Get("Authorization"))
		if !ok {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, p.issuer+"/.well-known/oauth-protected-resource"+OAuthPath))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Header.Set("X-Fake-Subject", subject)
		oauthMCP.ServeHTTP(w, r)
	})
	mux.HandleFunc(KeyPath, func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-Api-Key")
		if key == "" {
			http.Error(w, "missing X-Api-Key", http.StatusUnauthorized)
			return
		}
		r.Header.Set("X-Fake-Subject", "key:"+key)
		keyMCP.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /.well-known/oauth-protected-resource"+OAuthPath, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"resource": p.issuer + OAuthPath, "authorization_servers": []string{p.issuer}})
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": p.issuer, "authorization_endpoint": p.issuer + "/authorize", "token_endpoint": p.issuer + "/token",
			"registration_endpoint": p.issuer + "/register", "response_types_supported": []string{"code"},
			"code_challenge_methods_supported": []string{"S256"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		})
	})
	mux.HandleFunc("POST /register", p.register)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	// Test hook: forget every token, as if the user revoked access at the provider.
	mux.HandleFunc("POST /revoke-all", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		p.access, p.refresh = map[string]token{}, map[string]string{}
		p.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomString() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *Protected) check(header string) (string, bool) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.access[tok]
	if !ok || time.Now().After(t.expires) {
		return "", false
	}
	return t.subject, true
}

func (p *Protected) register(w http.ResponseWriter, r *http.Request) {
	var meta map[string]any
	_ = json.NewDecoder(r.Body).Decode(&meta)
	id := "client-" + randomString()
	p.mu.Lock()
	p.clients[id] = true
	p.mu.Unlock()
	meta["client_id"] = id
	writeJSON(w, http.StatusCreated, meta)
}

// authorize approves at once, as a new upstream identity.
func (p *Protected) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	known := p.clients[q.Get("client_id")]
	p.subjects++
	subject := fmt.Sprintf("upstream-user-%d", p.subjects)
	code := randomString()
	if known {
		p.codes[code] = grant{subject: subject, clientID: q.Get("client_id"), redirect: q.Get("redirect_uri"), challenge: q.Get("code_challenge")}
	}
	p.mu.Unlock()
	if !known || q.Get("code_challenge_method") != "S256" || q.Get("resource") != p.issuer+OAuthPath {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	u, _ := url.Parse(q.Get("redirect_uri"))
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Protected) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	defer p.mu.Unlock()
	var subject string
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || g.redirect != r.PostForm.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		subject = g.subject
	case "refresh_token":
		s, ok := p.refresh[r.PostForm.Get("refresh_token")]
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		delete(p.refresh, r.PostForm.Get("refresh_token"))
		subject = s
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	access, refresh := randomString(), randomString()
	p.access[access] = token{subject: subject, expires: time.Now().Add(time.Hour)}
	p.refresh[refresh] = subject
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": refresh})
}
