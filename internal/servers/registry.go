// Package servers keeps the set of upstream MCP servers: those from the configuration
// file, which are read-only, plus those registered in the admin UI and stored in the
// database. Changes reach every replica through a notification and a version check.
package servers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"drawbridge/internal/secret"
	"drawbridge/internal/store"
	"drawbridge/internal/upstream"
)

// ChangeChannel announces server changes to every replica.
const ChangeChannel = "drawbridge:servers"

const pollInterval = 30 * time.Second

// Errors returned by Save and Delete.
var (
	// ErrReadOnly refuses changes to servers defined in the configuration file.
	ErrReadOnly = errors.New("this server is defined in the configuration file; change it there")
	// ErrInvalid wraps a validation failure that the user can fix.
	ErrInvalid = errors.New("invalid server")
)

// Secrets are the secret parts of a registered server, stored encrypted.
type Secrets struct {
	Headers      map[string]string `json:"headers,omitempty"`
	ClientSecret string            `json:"clientSecret,omitempty"`
}

// Applier receives the full server list after every change (an *upstream.Pool).
type Applier interface {
	SetServers([]upstream.ServerConfig)
}

// Registry merges file and database servers and applies them.
type Registry struct {
	store  *store.Store
	box    *secret.Box
	file   []upstream.ServerConfig
	apply  Applier
	logger *slog.Logger

	mu      sync.Mutex
	version int64
	current []upstream.ServerConfig
}

// New creates a registry; call Reload before use.
func New(st *store.Store, box *secret.Box, file []upstream.ServerConfig, apply Applier, logger *slog.Logger) *Registry {
	return &Registry{store: st, box: box, file: file, apply: apply, logger: logger, version: -1}
}

func additional(name string) []byte { return []byte("server:" + name) }

// Reload reads registered servers if they changed and applies the merged list.
func (r *Registry) Reload(ctx context.Context) error {
	v, err := r.store.ServersVersion(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	same := v == r.version
	r.mu.Unlock()
	if same {
		return nil
	}
	records, version, err := r.store.Servers(ctx)
	if err != nil {
		return err
	}
	merged := slices.Clone(r.file)
	taken := map[string]bool{}
	for _, c := range r.file {
		taken[c.Name] = true
	}
	for _, rec := range records {
		if !rec.Enabled {
			continue
		}
		if taken[rec.Name] {
			r.logger.Warn("ignoring registered server that the configuration file also defines", "server", rec.Name)
			continue
		}
		cfg, err := r.decode(rec)
		if err != nil {
			r.logger.Error("ignoring unreadable registered server", "server", rec.Name, "err", err)
			continue
		}
		merged = append(merged, cfg)
	}
	r.mu.Lock()
	if version <= r.version {
		r.mu.Unlock()
		return nil
	}
	r.version, r.current = version, merged
	r.mu.Unlock()
	r.apply.SetServers(merged)
	r.logger.Info("upstream servers loaded", "servers", len(merged), "version", version)
	return nil
}

// Watch reloads on notifications and every pollInterval until ctx ends.
func (r *Registry) Watch(ctx context.Context, notify <-chan struct{}) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-notify:
		case <-t.C:
		}
		if err := r.Reload(ctx); err != nil {
			r.logger.Warn("reloading upstream servers failed", "err", err)
		}
	}
}

func (r *Registry) decode(rec store.ServerRecord) (upstream.ServerConfig, error) {
	var cfg upstream.ServerConfig
	if err := json.Unmarshal(rec.Definition, &cfg); err != nil {
		return cfg, err
	}
	cfg.Name, cfg.Source = rec.Name, upstream.SourceAdmin
	if len(rec.Secrets) > 0 {
		plain, err := r.box.Open(rec.Secrets, additional(rec.Name))
		if err != nil {
			return cfg, err
		}
		var sec Secrets
		if err := json.Unmarshal(plain, &sec); err != nil {
			return cfg, err
		}
		cfg.SecretValues, cfg.Auth.ClientSecretValue = sec.Headers, sec.ClientSecret
	}
	return cfg, nil
}

// View describes a server for the admin UI; secret values are never included.
type View struct {
	upstream.ServerConfig
	Source           string   `json:"source"`
	Enabled          bool     `json:"enabled"`
	SecretHeaderKeys []string `json:"secretHeaderKeys"`
	HasClientSecret  bool     `json:"hasClientSecret"`
}

// List returns every server, file ones first, without secret values.
func (r *Registry) List(ctx context.Context) ([]View, error) {
	var out []View
	for _, c := range r.file {
		out = append(out, view(c, true))
	}
	records, _, err := r.store.Servers(ctx)
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		cfg, err := r.decode(rec)
		if err != nil {
			continue
		}
		out = append(out, view(cfg, rec.Enabled))
	}
	return out, nil
}

func view(c upstream.ServerConfig, enabled bool) View {
	v := View{ServerConfig: c, Source: c.Source, Enabled: enabled, HasClientSecret: c.Auth.ClientSecret() != ""}
	for k := range c.SecretValues {
		v.SecretHeaderKeys = append(v.SecretHeaderKeys, k)
	}
	for k := range c.SecretHeaders {
		v.SecretHeaderKeys = append(v.SecretHeaderKeys, k)
	}
	slices.Sort(v.SecretHeaderKeys)
	return v
}

func (r *Registry) isFile(name string) bool {
	for _, c := range r.file {
		if c.Name == name {
			return true
		}
	}
	return false
}

// Save registers or updates a server. secrets nil keeps the stored secrets.
func (r *Registry) Save(ctx context.Context, cfg upstream.ServerConfig, secrets *Secrets, enabled bool) error {
	if r.isFile(cfg.Name) {
		return ErrReadOnly
	}
	// Environment-based secrets are for the configuration file only.
	cfg.SecretHeaders, cfg.Auth.ClientSecretEnv = nil, ""
	check := cfg
	if secrets != nil {
		check.SecretValues, check.Auth.ClientSecretValue = secrets.Headers, secrets.ClientSecret
	} else if rec, err := r.store.Server(ctx, cfg.Name); err == nil {
		if old, err := r.decode(rec); err == nil {
			check.SecretValues, check.Auth.ClientSecretValue = old.SecretValues, old.Auth.ClientSecretValue
		}
	}
	if err := upstream.Validate([]upstream.ServerConfig{check}); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	def, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	rec := store.ServerRecord{Name: cfg.Name, Definition: def, Enabled: enabled}
	if secrets != nil && (len(secrets.Headers) > 0 || secrets.ClientSecret != "") {
		data, _ := json.Marshal(secrets)
		rec.Secrets = r.box.Seal(data, additional(cfg.Name))
	}
	if err := r.store.SaveServer(ctx, rec, secrets == nil); err != nil {
		return err
	}
	return r.Reload(ctx)
}

// Delete removes a registered server, with its users' credentials.
func (r *Registry) Delete(ctx context.Context, name string) error {
	if r.isFile(name) {
		return ErrReadOnly
	}
	if err := r.store.DeleteServer(ctx, name); err != nil {
		return err
	}
	return r.Reload(ctx)
}

// ValidName reports whether a server name is acceptable, for early form feedback.
func ValidName(name string) error {
	if err := upstream.Validate([]upstream.ServerConfig{{Name: name, URL: "https://placeholder.invalid"}}); err != nil {
		return fmt.Errorf("invalid name: %s", strings.TrimSpace(err.Error()))
	}
	return nil
}
