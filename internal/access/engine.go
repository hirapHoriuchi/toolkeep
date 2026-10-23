package access

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"

	"drawbridge/internal/mcpproxy"
	"drawbridge/internal/store"
	"drawbridge/internal/upstream"
)

// ChangeChannel is the pub/sub channel that announces access changes to every replica.
const ChangeChannel = "drawbridge:access"

// pollInterval is the fallback for noticing changes made by other replicas when a
// change notification is missed.
const pollInterval = 30 * time.Second

// rule is one compiled statement: actions and resources are patterns.
type rule struct {
	policy    string // policy name, for explanations
	effect    string
	actions   []string
	resources []string
}

// snapshot is an immutable compiled copy of the access data.
type snapshot struct {
	version int64
	rules   map[string][]rule // user ID -> every rule that applies to the user
	// who can be reached through each policy, for reverse lookups
	data store.AccessData
}

// Engine evaluates access in memory. Reload swaps in a new snapshot; evaluation never
// touches the database.
type Engine struct {
	store  *store.Store
	logger *slog.Logger

	mu       sync.RWMutex
	snap     *snapshot
	onChange []func()
}

// NewEngine creates an engine; call Reload before use.
func NewEngine(s *store.Store, logger *slog.Logger) *Engine {
	return &Engine{store: s, logger: logger, snap: &snapshot{rules: map[string][]rule{}}}
}

// OnChange registers f to run after a reload changed the data.
func (e *Engine) OnChange(f func()) {
	e.mu.Lock()
	e.onChange = append(e.onChange, f)
	e.mu.Unlock()
}

// Reload reads the access data if it changed since the last load.
func (e *Engine) Reload(ctx context.Context) error {
	v, err := e.store.AccessVersion(ctx)
	if err != nil {
		return err
	}
	e.mu.RLock()
	same := e.snap.version == v
	e.mu.RUnlock()
	if same {
		return nil
	}
	d, err := e.store.LoadAccess(ctx)
	if err != nil {
		return err
	}
	snap := compile(d, e.logger)
	e.mu.Lock()
	if snap.version <= e.snap.version {
		e.mu.Unlock()
		return nil // a concurrent reload got here first
	}
	e.snap = snap
	callbacks := append([]func(){}, e.onChange...)
	e.mu.Unlock()
	e.logger.Info("access rules reloaded", "version", snap.version, "users", len(snap.rules))
	for _, f := range callbacks {
		f()
	}
	return nil
}

// Watch reloads whenever notify fires (another replica or the CLI changed the data),
// and every pollInterval as a fallback, until ctx ends.
func (e *Engine) Watch(ctx context.Context, notify <-chan struct{}) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-notify:
		case <-t.C:
		}
		if err := e.Reload(ctx); err != nil {
			e.logger.Warn("reloading access rules failed", "err", err)
		}
	}
}

func compile(d store.AccessData, logger *slog.Logger) *snapshot {
	toolsets := map[string][]string{}
	for _, t := range d.Toolsets {
		toolsets[t.Name] = t.Items
	}
	policies := map[string][]rule{}
	for _, p := range d.Policies {
		doc, err := ParseDocument(p.Document)
		if err != nil {
			logger.Error("ignoring invalid policy", "policy", p.Name, "err", err)
			continue
		}
		for _, st := range doc.Statements {
			r := rule{policy: p.Name, effect: st.Effect, actions: st.Actions}
			for _, res := range st.Resources {
				r.resources = append(r.resources, expand(res, toolsets)...)
			}
			policies[p.ID] = append(policies[p.ID], r)
		}
	}
	members := map[string][]string{} // group ID -> user IDs
	for _, g := range d.Groups {
		members[g.ID] = g.Members
	}
	rules := map[string][]rule{}
	for _, a := range d.Attachments {
		users := []string{a.PrincipalID}
		if a.PrincipalType == store.PrincipalGroup {
			users = members[a.PrincipalID]
		}
		for _, u := range users {
			rules[u] = append(rules[u], policies[a.PolicyID]...)
		}
	}
	return &snapshot{version: d.Version, rules: rules, data: d}
}

// expand turns convenience resources into tool patterns: a server means all its tools,
// and a tool set means its items. Unknown tool sets expand to nothing.
func expand(res string, toolsets map[string][]string) []string {
	switch {
	case strings.HasPrefix(res, serverPrefix):
		return []string{toolPrefix + strings.TrimPrefix(res, serverPrefix) + "/*"}
	case strings.HasPrefix(res, toolsetPrefix):
		var out []string
		for _, item := range toolsets[strings.TrimPrefix(res, toolsetPrefix)] {
			if strings.HasPrefix(item, skillPrefix) {
				out = append(out, item)
			} else {
				out = append(out, toolPrefix+item)
			}
		}
		return out
	default:
		return []string{res}
	}
}

func (r rule) matches(action, resource string) bool {
	return matchAny(r.actions, action) && matchAny(r.resources, resource)
}

func matchAny(patterns []string, v string) bool {
	for _, p := range patterns {
		if Match(p, v) {
			return true
		}
	}
	return false
}

// Allowed reports whether user may perform action on resource: some Allow matches and
// no Deny does. Everything is denied by default.
func (e *Engine) Allowed(userID, action, resource string) bool {
	return e.Explain(userID, action, resource).Allowed
}

// Decision explains an evaluation.
type Decision struct {
	Allowed   bool
	AllowedBy []string // policies with a matching Allow
	DeniedBy  []string // policies with a matching Deny
}

// Explain evaluates and reports which policies decided.
func (e *Engine) Explain(userID, action, resource string) Decision {
	e.mu.RLock()
	rules := e.snap.rules[userID]
	e.mu.RUnlock()
	var d Decision
	for _, r := range rules {
		if !r.matches(action, resource) {
			continue
		}
		if r.effect == Deny {
			d.DeniedBy = append(d.DeniedBy, r.policy)
		} else {
			d.AllowedBy = append(d.AllowedBy, r.policy)
		}
	}
	d.Allowed = len(d.AllowedBy) > 0 && len(d.DeniedBy) == 0
	return d
}

// CanUseTool implements mcpproxy.Authorizer. The connect placeholder of a per-user
// server is open to anyone who may use at least one of the server's tools.
func (e *Engine) CanUseTool(userID string, entry mcpproxy.Entry) bool {
	if entry.Original == upstream.ConnectTool {
		return e.CanUseServer(userID, entry.Server)
	}
	return e.Allowed(userID, ActionCallTool, ToolResource(entry.Server, entry.Original))
}

// CanUseSkill reports whether a user may see and read an Agent Skill.
func (e *Engine) CanUseSkill(userID, name string) bool {
	return e.Allowed(userID, ActionUseSkill, SkillResource(name))
}

// CanUseServer reports whether some Allow could grant the user a tool of server, and no
// Deny covers the whole server. It decides who may connect their account to a per-user
// server before its tools are known.
func (e *Engine) CanUseServer(userID, server string) bool {
	e.mu.RLock()
	rules := e.snap.rules[userID]
	e.mu.RUnlock()
	target := toolPrefix + server + "/"
	allowed := false
	for _, r := range rules {
		if !matchAny(r.actions, ActionCallTool) {
			continue
		}
		for _, res := range r.resources {
			switch r.effect {
			case Allow:
				lit, _, _ := strings.Cut(res, "*")
				// The pattern reaches into this server's tools, or names some of them.
				if strings.HasPrefix(target, lit) || strings.HasPrefix(lit, target) {
					allowed = true
				}
			case Deny:
				if Match(res, target) && Match(res, target+"any") {
					return false
				}
			}
		}
	}
	return allowed
}

// Users returns the IDs of every user who has at least one rule, for reverse lookups.
func (e *Engine) Users() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ids := make([]string, 0, len(e.snap.rules))
	for id := range e.snap.rules {
		ids = append(ids, id)
	}
	return ids
}

// Validate checks a policy document given as JSON.
func Validate(doc json.RawMessage) error {
	_, err := ParseDocument(doc)
	return err
}
