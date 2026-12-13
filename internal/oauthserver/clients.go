package oauthserver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

const (
	maxRedirectURIs      = 10
	registrationsPerHour = 30 // per client IP
	cimdRefreshAfter     = 24 * time.Hour
	cimdFetchTimeout     = 5 * time.Second
)

var errBadClient = errors.New("invalid client")

// clientMetadata is the subset of RFC 7591 / CIMD fields the gateway uses.
type clientMetadata struct {
	ClientID                string   `json:"client_id,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
}

func (m *clientMetadata) validate() error {
	if len(m.RedirectURIs) == 0 || len(m.RedirectURIs) > maxRedirectURIs {
		return fmt.Errorf("redirect_uris must list 1 to %d URIs", maxRedirectURIs)
	}
	for _, u := range m.RedirectURIs {
		if err := validRedirect(u); err != nil {
			return err
		}
	}
	// Only public clients with PKCE are supported; secrets add nothing for CLI and
	// desktop clients, which cannot keep them.
	if m.TokenEndpointAuthMethod != "" && m.TokenEndpointAuthMethod != "none" {
		return errors.New(`token_endpoint_auth_method must be "none"`)
	}
	if len([]rune(m.ClientName)) > 200 {
		return errors.New("client_name is too long")
	}
	return nil
}

// validRedirect allows https URLs, http on loopback (native apps, RFC 8252) and private
// app schemes, and refuses schemes that can run code in the browser.
func validRedirect(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.Scheme == "" {
		return fmt.Errorf("invalid redirect URI %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("invalid redirect URI %q", raw)
		}
	case "http":
		if !isLoopback(u.Hostname()) {
			return fmt.Errorf("redirect URI %q: plain http is allowed only for localhost", raw)
		}
	case "javascript", "data", "file", "vbscript", "about", "blob":
		return fmt.Errorf("redirect URI %q: scheme not allowed", raw)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// redirectMatches compares a requested redirect URI with a registered one. Loopback
// URIs match on any port, because native apps pick a free port at run time (RFC 8252).
func redirectMatches(registered, requested string) bool {
	if registered == requested {
		return true
	}
	a, errA := url.Parse(registered)
	b, errB := url.Parse(requested)
	if errA != nil || errB != nil || a.Scheme != "http" || b.Scheme != "http" || !isLoopback(a.Hostname()) {
		return false
	}
	return a.Hostname() == b.Hostname() && a.Path == b.Path && a.RawQuery == b.RawQuery
}

func (s *Server) registerClient(w http.ResponseWriter, r *http.Request) {
	if !s.register.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, oauthError{"temporarily_unavailable", "too many registrations; try again later"})
		return
	}
	var m clientMetadata
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&m); err != nil {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_client_metadata", "body must be JSON client metadata"})
		return
	}
	if err := m.validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_redirect_uri", err.Error()})
		return
	}
	m.ClientID = "dcr_" + secret.NewToken()
	m.TokenEndpointAuthMethod = "none"
	m.GrantTypes = []string{"authorization_code", "refresh_token"}
	m.ResponseTypes = []string{"code"}
	doc, _ := json.Marshal(m)
	if err := s.opts.Store.SaveClient(r.Context(), store.OAuthClient{
		ID: m.ClientID, Kind: store.ClientDCR, Name: m.ClientName, RedirectURIs: m.RedirectURIs, Metadata: doc,
	}); err != nil {
		s.opts.Logger.Error("saving registered client failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, oauthError{"server_error", ""})
		return
	}
	s.opts.Logger.Info("client registered", "client", m.ClientID, "name", m.ClientName)
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  m.ClientID,
		"client_id_issued_at":        time.Now().Unix(),
		"client_name":                m.ClientName,
		"redirect_uris":              m.RedirectURIs,
		"token_endpoint_auth_method": m.TokenEndpointAuthMethod,
		"grant_types":                m.GrantTypes,
		"response_types":             m.ResponseTypes,
	})
}

// isCIMD reports whether a client_id is a metadata document URL.
func isCIMD(clientID string) bool {
	u, err := url.Parse(clientID)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Path != "" && u.Path != "/" && u.User == nil && u.Fragment == ""
}

// client loads a registered client, fetching (and caching) metadata documents for
// URL-shaped client IDs.
func (s *Server) client(ctx context.Context, clientID string) (store.OAuthClient, error) {
	c, err := s.opts.Store.Client(ctx, clientID)
	if err == nil && (c.Kind != store.ClientCIMD || time.Since(c.FetchedAt) < cimdRefreshAfter) {
		return c, nil
	}
	if !isCIMD(clientID) {
		return store.OAuthClient{}, errBadClient
	}
	fetched, ferr := s.fetchCIMD(ctx, clientID)
	if ferr != nil {
		if err == nil {
			// Keep using a stale document if the refresh fails.
			s.opts.Logger.Warn("refreshing client metadata failed; using cached copy", "client", clientID, "err", ferr)
			return c, nil
		}
		s.opts.Logger.Warn("fetching client metadata failed", "client", clientID, "err", ferr)
		return store.OAuthClient{}, errBadClient
	}
	if err := s.opts.Store.SaveClient(ctx, fetched); err != nil {
		return store.OAuthClient{}, err
	}
	return fetched, nil
}

func (s *Server) fetchCIMD(ctx context.Context, clientID string) (store.OAuthClient, error) {
	ctx, cancel := context.WithTimeout(ctx, cimdFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return store.OAuthClient{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.fetch.Do(req)
	if err != nil {
		return store.OAuthClient{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return store.OAuthClient{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRequestBytes+1))
	if err != nil {
		return store.OAuthClient{}, err
	}
	if len(body) > maxRequestBytes {
		return store.OAuthClient{}, errors.New("metadata document too large")
	}
	var m clientMetadata
	if err := json.Unmarshal(body, &m); err != nil {
		return store.OAuthClient{}, fmt.Errorf("metadata document: %w", err)
	}
	if m.ClientID != clientID {
		return store.OAuthClient{}, errors.New("metadata document client_id does not match its URL")
	}
	if err := m.validate(); err != nil {
		return store.OAuthClient{}, err
	}
	return store.OAuthClient{ID: clientID, Kind: store.ClientCIMD, Name: m.ClientName, RedirectURIs: m.RedirectURIs, Metadata: body}, nil
}

// NewFetchClient returns the HTTP client for client metadata documents. It refuses to
// connect to private, loopback and link-local addresses. Without a proxy the address is
// checked at dial time, so DNS rebinding cannot slip past. With an outbound proxy, the
// host is resolved here, checked, and the request is sent to that exact IP (CONNECT to
// the IP, TLS still verified for the host name), so the proxy cannot resolve it again
// to a different address.
func NewFetchClient() *http.Client {
	dialer := &net.Dialer{Timeout: cimdFetchTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !publicIP(ip) {
			return fmt.Errorf("refusing to fetch client metadata from %s", host)
		}
		return nil
	}}
	direct := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: cimdFetchTimeout, MaxIdleConns: 10}
	return &http.Client{
		Timeout:       cimdFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			proxy, err := http.ProxyFromEnvironment(r)
			if err != nil {
				return nil, err
			}
			if proxy == nil {
				return direct.RoundTrip(r)
			}
			return pinnedThroughProxy(r, proxy)
		}),
	}
}

// pinnedThroughProxy sends r through proxy to a single checked public IP of its host.
func pinnedThroughProxy(r *http.Request, proxy *url.URL) (*http.Response, error) {
	host := r.URL.Hostname()
	addrs, err := net.DefaultResolver.LookupNetIP(r.Context(), "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	for _, a := range addrs {
		if !publicIP(a) {
			return nil, fmt.Errorf("refusing to fetch client metadata from %s (%s)", host, a)
		}
	}
	port := r.URL.Port()
	if port == "" {
		port = "443"
	}
	pinned := r.Clone(r.Context())
	pinned.URL.Host = net.JoinHostPort(addrs[0].Unmap().String(), port)
	pinned.Host = r.URL.Host
	t := &http.Transport{
		Proxy:               http.ProxyURL(proxy),
		TLSClientConfig:     &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: cimdFetchTimeout,
		DisableKeepAlives:   true,
	}
	return t.RoundTrip(pinned)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && // carrier-grade NAT
		!netip.MustParsePrefix("fc00::/7").Contains(ip)
}

// limiter allows n events per window for each key.
type limiter struct {
	n      int
	window time.Duration
	mu     sync.Mutex
	counts map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func newLimiter(n int, per time.Duration) *limiter {
	return &limiter{n: n, window: per, counts: map[string]*window{}}
}

func (l *limiter) allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.counts) > 10_000 {
		for k, w := range l.counts {
			if now.Sub(w.start) > l.window {
				delete(l.counts, k)
			}
		}
	}
	w := l.counts[key]
	if w == nil || now.Sub(w.start) > l.window {
		w = &window{start: now}
		l.counts[key] = w
	}
	w.n++
	return w.n <= l.n
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
