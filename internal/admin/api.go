// Package admin serves the JSON API behind the admin UI. Every endpoint checks an
// admin:* action against the caller's policies; root may do everything.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/cache"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/servers"
	"github.com/hirapHoriuchi/toolkeep/internal/skills"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

// maxBody bounds request bodies.
const maxBody = 1 << 20

// Options configures the API.
type Options struct {
	Store    *store.Store
	Box      *secret.Box
	Auth     *webauth.Service
	Rules    *access.Engine
	Registry *servers.Registry
	Pool     *upstream.Pool
	Cache    *cache.Cache // announces changes to other replicas; may be nil in tests
	Logger   *slog.Logger
	// SealProviderSecret encrypts an identity provider's client secret.
	SealProviderSecret func(id, secret string) []byte
	// Audit records every change made through the API; nil records nothing.
	Audit *audit.Recorder
	// Skills lists the Agent Skills served, for tool sets; nil when none are configured.
	Skills *skills.Catalog
	// Tokens issues personal access tokens; nil turns issuing off.
	Tokens Tokens
}

// Tokens issues personal access tokens (a *tokens.Service).
type Tokens interface {
	Enabled() bool
	MCPURL() string
	Days() []int
	Issue(ctx context.Context, userID, name string, days int) (store.PersonalToken, string, error)
	Expiry(store.PersonalToken) time.Time
}

// API serves /api/admin/.
type API struct {
	opts Options
	mux  *http.ServeMux
}

// New builds the API.
func New(opts Options) *API {
	a := &API{opts: opts, mux: http.NewServeMux()}
	a.routes()
	return a
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	a.mux.ServeHTTP(w, r)
}

// caller is the signed-in administrator of a request. Handlers of changes may name
// their target in event when the path does not (e.g. a new group's name).
type caller struct {
	user  store.User
	event *audit.Event
}

// statusRecorder remembers the status a handler answered with.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

// auditAction names a change after its route: "PUT /api/admin/groups/{id}" becomes
// "admin.groups.update", and "DELETE /api/admin/users/{id}/tokens/{token}" becomes
// "admin.users.tokens.delete".
func auditAction(r *http.Request) string {
	verb := map[string]string{http.MethodPost: "create", http.MethodPut: "update", http.MethodPatch: "update", http.MethodDelete: "delete"}[r.Method]
	var names []string
	for _, p := range strings.Split(strings.TrimPrefix(strings.TrimPrefix(r.Pattern, r.Method+" "), "/api/admin/"), "/") {
		if !strings.HasPrefix(p, "{") {
			names = append(names, p)
		}
	}
	return "admin." + strings.Join(names, ".") + "." + verb
}

func pathTarget(r *http.Request) string {
	var parts []string
	for _, k := range []string{"name", "id", "server", "tool", "token"} {
		if v := r.PathValue(k); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "/")
}

type handler func(w http.ResponseWriter, r *http.Request, c caller)

// guard wraps h so it runs only for a signed-in user allowed action. admin:AccessUI is
// always required as well.
func (a *API) guard(action string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cur, ok := a.opts.Auth.Current(r)
		if !ok || cur.Session.State != store.SessionAuthenticated {
			writeError(w, http.StatusUnauthorized, "sign in first")
			return
		}
		// Every change is audited, including refused ones; reads are not.
		var ev *audit.Event
		if r.Method != http.MethodGet {
			ev = &audit.Event{ActorID: cur.User.ID, ActorEmail: cur.User.Email, Action: auditAction(r), Target: pathTarget(r), Remote: audit.RemoteAddr(r)}
			rec := &statusRecorder{ResponseWriter: w}
			w = rec
			defer func() {
				switch {
				case rec.status == 0 || rec.status < 300:
					ev.Outcome, ev.Notify = audit.OK, true
				case rec.status == http.StatusForbidden:
					ev.Outcome = audit.Denied
				default:
					ev.Outcome = audit.Failed
				}
				a.opts.Audit.Record(*ev)
			}()
		}
		if !a.allowed(cur.User, access.ActionAccessUI) || (action != "" && !a.allowed(cur.User, action)) {
			writeError(w, http.StatusForbidden, "you are not allowed to do this")
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		if ev == nil {
			ev = &audit.Event{} // reads may set it too; it is discarded
		}
		h(w, r, caller{user: cur.User, event: ev})
	}
}

func (a *API) allowed(u store.User, action string) bool {
	return u.IsRoot || a.opts.Rules.Allowed(u.ID, action, access.AdminResource())
}

// accessChanged reloads the rules here and tells other replicas.
func (a *API) accessChanged(ctx context.Context) {
	if err := a.opts.Rules.Reload(ctx); err != nil {
		a.opts.Logger.Warn("reloading access rules failed", "err", err)
	}
	a.announce(ctx, access.ChangeChannel)
}

func (a *API) announce(ctx context.Context, channel string) {
	if a.opts.Cache == nil {
		return
	}
	if err := a.opts.Cache.Publish(ctx, channel); err != nil {
		a.opts.Logger.Warn("announcing a change failed; other replicas catch up within 30 seconds", "err", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// fail maps store errors to HTTP answers and logs unexpected ones.
func (a *API) fail(w http.ResponseWriter, err error) {
	var rootOnly errRootOnly
	switch {
	case errors.As(err, &rootOnly):
		writeError(w, http.StatusForbidden, rootOnly.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrBuiltin), errors.Is(err, servers.ErrReadOnly):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, servers.ErrInvalid), errors.Is(err, store.ErrReservedName):
		badRequest(w, err)
	default:
		a.opts.Logger.Error("admin API request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// badRequest reports a validation error to the user.
func badRequest(w http.ResponseWriter, err error) {
	writeError(w, http.StatusBadRequest, strings.TrimSpace(err.Error()))
}

func (a *API) routes() {
	m := a.mux
	m.HandleFunc("GET /api/admin/me", a.guard("", a.me))
	m.HandleFunc("GET /api/admin/directory", a.guard("", a.directory))

	m.HandleFunc("GET /api/admin/servers", a.guard(access.ActionManageServers, a.listServers))
	m.HandleFunc("POST /api/admin/servers", a.guard(access.ActionManageServers, a.saveServer))
	m.HandleFunc("PUT /api/admin/servers/{name}", a.guard(access.ActionManageServers, a.saveServer))
	m.HandleFunc("DELETE /api/admin/servers/{name}", a.guard(access.ActionManageServers, a.deleteServer))
	m.HandleFunc("GET /api/admin/tools", a.guard(access.ActionManageToolsets, a.searchTools))

	m.HandleFunc("GET /api/admin/skills", a.guard(access.ActionManageToolsets, a.listSkills))
	m.HandleFunc("GET /api/admin/toolsets", a.guard(access.ActionManageToolsets, a.listToolsets))
	m.HandleFunc("POST /api/admin/toolsets", a.guard(access.ActionManageToolsets, a.saveToolset))
	m.HandleFunc("PUT /api/admin/toolsets/{id}", a.guard(access.ActionManageToolsets, a.saveToolset))
	m.HandleFunc("DELETE /api/admin/toolsets/{id}", a.guard(access.ActionManageToolsets, a.deleteToolset))

	m.HandleFunc("GET /api/admin/groups", a.guard(access.ActionManageGroups, a.listGroups))
	m.HandleFunc("POST /api/admin/groups", a.guard(access.ActionManageGroups, a.saveGroup))
	m.HandleFunc("PUT /api/admin/groups/{id}", a.guard(access.ActionManageGroups, a.saveGroup))
	m.HandleFunc("DELETE /api/admin/groups/{id}", a.guard(access.ActionManageGroups, a.deleteGroup))

	m.HandleFunc("GET /api/admin/policies", a.guard(access.ActionManagePolicies, a.listPolicies))
	m.HandleFunc("POST /api/admin/policies", a.guard(access.ActionManagePolicies, a.savePolicy))
	m.HandleFunc("PUT /api/admin/policies/{id}", a.guard(access.ActionManagePolicies, a.savePolicy))
	m.HandleFunc("DELETE /api/admin/policies/{id}", a.guard(access.ActionManagePolicies, a.deletePolicy))
	m.HandleFunc("GET /api/admin/attachments", a.guard(access.ActionManagePolicies, a.listAttachments))
	m.HandleFunc("PUT /api/admin/attachments", a.guard(access.ActionManagePolicies, a.setAttachment))
	m.HandleFunc("GET /api/admin/matrix", a.guard(access.ActionManagePolicies, a.matrix))

	m.HandleFunc("GET /api/admin/users", a.guard(access.ActionManageUsers, a.listUsers))
	m.HandleFunc("POST /api/admin/users", a.guard(access.ActionManageUsers, a.addUser))
	m.HandleFunc("PATCH /api/admin/users/{id}", a.guard(access.ActionManageUsers, a.updateUser))
	m.HandleFunc("POST /api/admin/users/{id}/password-link", a.guard(access.ActionManageUsers, a.sendPasswordLink))
	m.HandleFunc("GET /api/admin/users/{id}/access", a.guard(access.ActionManageUsers, a.userAccess))
	m.HandleFunc("GET /api/admin/users/{id}/tokens", a.guard(access.ActionManageUsers, a.userTokens))
	m.HandleFunc("POST /api/admin/users/{id}/tokens", a.guard(access.ActionIssueTokens, a.issueUserToken))
	m.HandleFunc("DELETE /api/admin/users/{id}/tokens/{token}", a.guard(access.ActionManageUsers, a.revokeUserToken))
	m.HandleFunc("GET /api/admin/tool-access/{server}/{tool}", a.guard(access.ActionManageUsers, a.toolAccess))

	m.HandleFunc("GET /api/admin/audit", a.guard(access.ActionViewAuditLog, a.listAudit))

	m.HandleFunc("GET /api/admin/providers", a.guard(access.ActionManageSSO, a.listProviders))
	m.HandleFunc("POST /api/admin/providers", a.guard(access.ActionManageSSO, a.saveProvider))
	m.HandleFunc("PUT /api/admin/providers/{id}", a.guard(access.ActionManageSSO, a.saveProvider))
	m.HandleFunc("DELETE /api/admin/providers/{id}", a.guard(access.ActionManageSSO, a.deleteProvider))
}

func (a *API) me(w http.ResponseWriter, _ *http.Request, c caller) {
	var actions []string
	for _, act := range access.KnownActions {
		if strings.HasPrefix(act, "admin:") && a.allowed(c.user, act) {
			actions = append(actions, act)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": c.user.Email, "root": c.user.IsRoot, "actions": actions})
}
