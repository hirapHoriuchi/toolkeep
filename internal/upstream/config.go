// Package upstream manages connections to the MCP servers behind the gateway.
package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// DefaultTimeout bounds a single tool call when a server does not set its own timeout.
const DefaultTimeout = 60 * time.Second

// namePattern keeps server names short and free of "_", so the "__" separator in
// namespaced tool names stays unambiguous.
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ServerConfig describes one upstream MCP server.
type ServerConfig struct {
	// Name is the namespace prefix for the server's tools, e.g. "wiki".
	Name string `json:"name"`
	// URL is the Streamable HTTP endpoint of the server.
	URL string `json:"url"`
	// Timeout bounds each tool call, e.g. "60s". Defaults to DefaultTimeout.
	Timeout Duration `json:"timeout,omitzero"`
	// Headers are sent on every request. Use only for non-secret values.
	Headers map[string]string `json:"headers,omitempty"`
	// SecretHeaders maps a header name to the environment variable holding its value,
	// so credentials never live in the config file.
	SecretHeaders map[string]string `json:"secretHeaders,omitempty"`
	// Auth selects how the gateway authenticates to the server beyond fixed headers.
	Auth AuthConfig `json:"auth,omitzero"`

	// SecretValues are secret header values held in memory, for servers registered in
	// the admin UI (whose secrets are stored encrypted rather than in the environment).
	SecretValues map[string]string `json:"-"`
	// Source is "file" for servers from the configuration file and "admin" for those
	// registered in the admin UI.
	Source string `json:"-"`
	// Generation identifies the destination and sign-in settings of a registered server;
	// credentials are stored only for the generation they were obtained under.
	Generation int64 `json:"-"`
}

// Server sources.
const (
	SourceFile  = "file"
	SourceAdmin = "admin"
)

// Upstream authentication types.
const (
	// AuthNone uses only the fixed headers above, shared by everyone.
	AuthNone = ""
	// AuthOAuthUser makes each user connect their own account with OAuth.
	AuthOAuthUser = "oauth_user"
	// AuthOAuthClient uses one OAuth client-credentials token, shared by everyone.
	AuthOAuthClient = "oauth_client"
	// AuthUserHeaders makes each user enter their own values for the listed headers,
	// e.g. a personal API key.
	AuthUserHeaders = "user_headers"
)

// AuthConfig configures upstream authentication.
type AuthConfig struct {
	Type string `json:"type,omitempty"`
	// ClientID and ClientSecretEnv name a client registered at the upstream's
	// authorization server. For oauth_user they are optional: without them the gateway
	// registers itself dynamically. For oauth_client they are required.
	ClientID        string   `json:"clientId,omitempty"`
	ClientSecretEnv string   `json:"clientSecretEnv,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	// AuthorizationServer overrides discovery through the server's protected-resource
	// metadata with an issuer URL.
	AuthorizationServer string `json:"authorizationServer,omitempty"`
	// Fields lists the headers each user fills in, for user_headers.
	Fields []HeaderField `json:"fields,omitempty"`
	// ClientSecretValue is the client secret held in memory, for servers registered in
	// the admin UI.
	ClientSecretValue string `json:"-"`
}

// HeaderField is a header a user provides for themselves.
type HeaderField struct {
	Header string `json:"header"`
	Label  string `json:"label,omitempty"`
	// Secret hides the stored value in the user's settings page.
	Secret bool `json:"secret,omitempty"`
}

// PerUser reports whether each user supplies their own credential.
func (s ServerConfig) PerUser() bool {
	return s.Auth.Type == AuthOAuthUser || s.Auth.Type == AuthUserHeaders
}

// ClientSecret returns the configured OAuth client secret, if any.
func (a AuthConfig) ClientSecret() string {
	if a.ClientSecretValue != "" {
		return a.ClientSecretValue
	}
	if a.ClientSecretEnv == "" {
		return ""
	}
	return os.Getenv(a.ClientSecretEnv)
}

// headerNamePattern accepts HTTP header names users may set (RFC 9110 tokens).
var headerNamePattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// Headers that would let a user break the connection or impersonate the gateway.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "transfer-encoding": true,
	"connection": true, "mcp-session-id": true, "mcp-protocol-version": true, "accept": true,
}

func (a AuthConfig) validate() error {
	var errs []error
	switch a.Type {
	case AuthNone, AuthOAuthUser:
	case AuthOAuthClient:
		if a.ClientID == "" || a.ClientSecret() == "" {
			errs = append(errs, errors.New("auth: oauth_client needs clientId and a client secret"))
		}
	case AuthUserHeaders:
		if len(a.Fields) == 0 {
			errs = append(errs, errors.New("auth: user_headers needs at least one field"))
		}
		for _, f := range a.Fields {
			if !headerNamePattern.MatchString(f.Header) || reservedHeaders[strings.ToLower(f.Header)] {
				errs = append(errs, fmt.Errorf("auth: field header %q is not allowed", f.Header))
			}
		}
	default:
		errs = append(errs, fmt.Errorf("auth: unknown type %q (use oauth_user, oauth_client or user_headers)", a.Type))
	}
	if a.ClientSecretEnv != "" && a.ClientSecret() == "" {
		errs = append(errs, fmt.Errorf("auth: environment variable %s is not set", a.ClientSecretEnv))
	}
	if a.AuthorizationServer != "" && !strings.HasPrefix(a.AuthorizationServer, "https://") && !strings.HasPrefix(a.AuthorizationServer, "http://") {
		errs = append(errs, errors.New("auth: authorizationServer must be an http(s) URL"))
	}
	return errors.Join(errs...)
}

// Duration is a time.Duration that reads from JSON strings such as "30s".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

type fileFormat struct {
	Servers []ServerConfig `json:"servers"`
}

// LoadFile reads upstream definitions from a JSON file of the form {"servers": [...]}.
// The loaded servers are marked SourceFile.
func LoadFile(path string) ([]ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("upstreams: %w", err)
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("upstreams: %s: %w", path, err)
	}
	if err := Validate(f.Servers); err != nil {
		return nil, fmt.Errorf("upstreams: %s: %w", path, err)
	}
	for i := range f.Servers {
		f.Servers[i].Source = SourceFile
	}
	return f.Servers, nil
}

// Validate checks names, URLs and timeouts, and that secret header variables are set.
func Validate(servers []ServerConfig) error {
	var errs []error
	seen := make(map[string]bool, len(servers))
	for i, s := range servers {
		where := fmt.Sprintf("servers[%d] (%s)", i, s.Name)
		if !namePattern.MatchString(s.Name) {
			errs = append(errs, fmt.Errorf("%s: name must match %s", where, namePattern))
		}
		if seen[s.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name", where))
		}
		seen[s.Name] = true

		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s: url must be an absolute http(s) URL", where))
		}
		if s.Timeout < 0 {
			errs = append(errs, fmt.Errorf("%s: timeout must be positive", where))
		}
		for _, hs := range []map[string]string{s.Headers, s.SecretValues} {
			for k, v := range hs {
				if !headerNamePattern.MatchString(k) || reservedHeaders[strings.ToLower(k)] || strings.ContainsAny(v, "\r\n") {
					errs = append(errs, fmt.Errorf("%s: header %q is not allowed", where, k))
				}
			}
		}
		if err := s.Auth.validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		for header, env := range s.SecretHeaders {
			if os.Getenv(env) == "" {
				errs = append(errs, fmt.Errorf("%s: secret header %s: environment variable %s is not set", where, header, env))
			}
		}
	}
	return errors.Join(errs...)
}

// timeout returns the effective per-call timeout.
func (s ServerConfig) timeout() time.Duration {
	if s.Timeout > 0 {
		return time.Duration(s.Timeout)
	}
	return DefaultTimeout
}

// header builds the static request headers, resolving secrets from the environment.
func (s ServerConfig) header() http.Header {
	h := make(http.Header, len(s.Headers)+len(s.SecretHeaders))
	for k, v := range s.Headers {
		h.Set(k, v)
	}
	for k, env := range s.SecretHeaders {
		h.Set(k, os.Getenv(env))
	}
	for k, v := range s.SecretValues {
		h.Set(k, v)
	}
	return h
}
