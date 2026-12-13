package connections

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
)

const (
	connectCookie = "toolkeep_connect"
	connectTTL    = 10 * time.Minute
	maxFieldBytes = 8 << 10
)

// Routes registers the settings pages on mux.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /connections", s.list)
	mux.HandleFunc("GET /connections/{server}/callback", s.callback)
	mux.HandleFunc("GET /connections/{server}/connect", s.connect)
	mux.HandleFunc("POST /connections/{server}/headers", s.saveHeaders)
	mux.HandleFunc("POST /connections/{server}/disconnect", s.disconnect)
}

type row struct {
	Name      string
	OAuth     bool
	Connected bool
	Since     string
	Fields    []upstream.HeaderField
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	u, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	conns, err := s.opts.Store.Connections(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	connected := map[string]store.Connection{}
	for _, c := range conns {
		connected[c.Server] = c
	}
	var rows []row
	for _, cfg := range s.servers.Configs() {
		if !cfg.PerUser() || (s.visible != nil && !s.visible(u.ID, cfg.Name)) {
			continue
		}
		rw := row{Name: cfg.Name, OAuth: cfg.Auth.Type == upstream.AuthOAuthUser, Fields: cfg.Auth.Fields}
		if c, ok := connected[cfg.Name]; ok {
			rw.Connected = true
			rw.Since = c.UpdatedAt.Local().Format("2006-01-02 15:04")
		}
		rows = append(rows, rw)
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.Name, b.Name) })
	desktop, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"toolkeep": map[string]any{
		"command": "npx", "args": []string{"-y", "mcp-remote", s.opts.MCPURL},
	}}}, "", "  ")
	s.opts.UI.Render(w, r, http.StatusOK, "connections", ui.Page{Title: "conn.title", Data: map[string]any{
		"Email":   u.Email,
		"Rows":    rows,
		"MCPURL":  s.opts.MCPURL,
		"Code":    "claude mcp add --transport http toolkeep " + s.opts.MCPURL,
		"Desktop": string(desktop),
	}})
}

// connectState travels in a sealed cookie between the redirect and the callback.
type connectState struct {
	UserID string `json:"user_id"`
	Server string `json:"server"`
	// Generation is the server's generation when the flow started.
	Generation int64  `json:"generation"`
	State      string `json:"state"`
	Verifier   string `json:"verifier"`
	Exp        int64  `json:"exp"`
}

// perUserServer resolves the {server} path value to a per-user server the user may use.
func (s *Service) perUserServer(w http.ResponseWriter, r *http.Request, userID string) (upstream.ServerConfig, bool) {
	cfg, ok := s.servers.Config(r.PathValue("server"))
	if !ok || !cfg.PerUser() || (s.visible != nil && !s.visible(userID, cfg.Name)) {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.notfound")
		return upstream.ServerConfig{}, false
	}
	return cfg, true
}

func (s *Service) connect(w http.ResponseWriter, r *http.Request) {
	u, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	cfg, ok := s.perUserServer(w, r, u.ID)
	if !ok {
		return
	}
	if cfg.Auth.Type == upstream.AuthUserHeaders {
		s.opts.UI.Render(w, r, http.StatusOK, "connect_headers", ui.Page{Title: "conn.keys", Data: map[string]any{
			"Server": cfg.Name, "Fields": cfg.Auth.Fields,
		}})
		return
	}
	conf, err := s.oauthConfig(r.Context(), cfg)
	if err != nil {
		s.opts.Logger.Error("preparing upstream sign-in failed", "upstream", cfg.Name, "err", err)
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.upstream")
		return
	}
	st := connectState{UserID: u.ID, Server: cfg.Name, Generation: cfg.Generation, State: secret.NewToken(), Verifier: oauth2.GenerateVerifier(), Exp: time.Now().Add(connectTTL).Unix()}
	data, _ := json.Marshal(st)
	http.SetCookie(w, &http.Cookie{
		Name: connectCookie, Value: base64.RawURLEncoding.EncodeToString(s.opts.Box.Seal(data, []byte(connectCookie))),
		Path: "/connections/", MaxAge: int(connectTTL.Seconds()), HttpOnly: true,
		Secure: s.opts.PublicURL.Scheme == "https", SameSite: http.SameSiteLaxMode,
	})
	// RFC 8707: ask for a token for this server only.
	http.Redirect(w, r, conf.AuthCodeURL(st.State, oauth2.S256ChallengeOption(st.Verifier), oauth2.SetAuthURLParam("resource", cfg.URL)), http.StatusSeeOther)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	u, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	var st connectState
	c, err := r.Cookie(connectCookie)
	http.SetCookie(w, &http.Cookie{Name: connectCookie, Value: "", Path: "/connections/", MaxAge: -1})
	if err == nil {
		var raw, plain []byte
		if raw, err = base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			if plain, err = s.opts.Box.Open(raw, []byte(connectCookie)); err == nil {
				err = json.Unmarshal(plain, &st)
			}
		}
	}
	// The flow must finish in the browser, and for the user, that started it.
	if err != nil || st.UserID != u.ID || st.Server != r.PathValue("server") || time.Now().Unix() > st.Exp ||
		st.State == "" || !constantEqual(st.State, r.URL.Query().Get("state")) {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.upstream")
		return
	}
	// A flow started before the server's settings changed is abandoned: its code belongs
	// to the old authorization server.
	cfg, ok := s.servers.Config(st.Server)
	if !ok || cfg.Auth.Type != upstream.AuthOAuthUser || cfg.Generation != st.Generation {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.upstream")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.opts.Logger.Info("upstream sign-in refused", "upstream", cfg.Name, "error", e)
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.upstream")
		return
	}
	conf, err := s.oauthConfig(r.Context(), cfg)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// RFC 9207: if the server identifies itself in the response, it must be the one
	// this flow was sent to.
	if client, err := s.discover(r.Context(), cfg); err == nil {
		iss := r.URL.Query().Get("iss")
		if (client.meta.IssParameter && iss == "") || (iss != "" && strings.TrimRight(iss, "/") != strings.TrimRight(client.meta.Issuer, "/")) {
			s.opts.Logger.Warn("authorization response from an unexpected issuer", "upstream", cfg.Name, "iss", iss)
			s.opts.UI.Error(w, r, http.StatusBadRequest, "err.upstream")
			return
		}
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, s.opts.HTTPClient)
	tok, err := conf.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier), oauth2.SetAuthURLParam("resource", cfg.URL))
	if err != nil {
		s.opts.Logger.Warn("upstream code exchange failed", "upstream", cfg.Name, "err", err)
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.upstream")
		return
	}
	if err := s.store(r.Context(), u.ID, cfg, store.ConnectionOAuth, tok, expiry(tok)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user connected an upstream account", "upstream", cfg.Name, "user", u.ID)
	s.opts.Audit.Record(audit.Event{ActorID: u.ID, ActorEmail: u.Email, Action: "connection.connect", Target: cfg.Name, Remote: audit.RemoteAddr(r)})
	s.servers.RefreshUser(u.ID)
	s.opts.UI.Render(w, r, http.StatusOK, "connected", ui.Page{Title: "conn.done", Data: map[string]string{"Server": cfg.Name}})
}

func (s *Service) store(ctx context.Context, userID string, cfg upstream.ServerConfig, kind string, v any, exp *time.Time) error {
	sealed, err := s.seal(userID, cfg.Name, v)
	if err != nil {
		return err
	}
	return s.opts.Store.SaveConnection(ctx, store.Connection{UserID: userID, Server: cfg.Name, Kind: kind, Secret: sealed, ExpiresAt: exp}, cfg.Generation)
}

// saveHeaders stores a user's own header values, from the form fields or from a JSON
// object of header names to values.
func (s *Service) saveHeaders(w http.ResponseWriter, r *http.Request) {
	u, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	cfg, ok := s.perUserServer(w, r, u.ID)
	if !ok || cfg.Auth.Type != upstream.AuthUserHeaders {
		if ok {
			s.opts.UI.Error(w, r, http.StatusNotFound, "err.notfound")
		}
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFieldBytes)
	values := map[string]string{}
	if raw := strings.TrimSpace(r.PostFormValue("json")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &values); err != nil {
			s.opts.UI.Error(w, r, http.StatusBadRequest, "err.json")
			return
		}
	} else {
		for _, f := range cfg.Auth.Fields {
			values[f.Header] = r.PostFormValue(f.Header)
		}
	}
	clean := map[string]string{}
	for _, f := range cfg.Auth.Fields {
		v := strings.TrimSpace(values[f.Header])
		if v == "" || strings.ContainsAny(v, "\r\n") {
			s.opts.UI.Error(w, r, http.StatusBadRequest, "err.fields")
			return
		}
		clean[f.Header] = v
	}
	if err := s.store(r.Context(), u.ID, cfg, store.ConnectionHeaders, clean, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user saved upstream credentials", "upstream", cfg.Name, "user", u.ID)
	s.opts.Audit.Record(audit.Event{ActorID: u.ID, ActorEmail: u.Email, Action: "connection.keys", Target: cfg.Name, Remote: audit.RemoteAddr(r)})
	s.servers.RefreshUser(u.ID)
	http.Redirect(w, r, "/connections", http.StatusSeeOther)
}

func (s *Service) disconnect(w http.ResponseWriter, r *http.Request) {
	u, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	if err := s.opts.Store.DeleteConnection(r.Context(), u.ID, r.PathValue("server")); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user disconnected an upstream account", "upstream", r.PathValue("server"), "user", u.ID)
	s.opts.Audit.Record(audit.Event{ActorID: u.ID, ActorEmail: u.Email, Action: "connection.disconnect", Target: r.PathValue("server"), Remote: audit.RemoteAddr(r)})
	s.servers.RefreshUser(u.ID)
	http.Redirect(w, r, "/connections", http.StatusSeeOther)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrStaleServer) {
		s.opts.UI.Error(w, r, http.StatusConflict, "err.upstream")
		return
	}
	s.opts.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	s.opts.UI.Error(w, r, http.StatusInternalServerError, "err.generic")
}

func constantEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
