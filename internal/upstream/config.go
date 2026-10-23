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
	"time"
)

// DefaultTimeout bounds a single tool call when a server does not set its own timeout.
const DefaultTimeout = 60 * time.Second

// namePattern keeps server names short and free of "_", so the "__" separator in
// namespaced tool names stays unambiguous.
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ServerConfig describes one upstream MCP server.
type ServerConfig struct {
	// Name is the namespace prefix for the server's tools, e.g. "notion".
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
	return h
}
