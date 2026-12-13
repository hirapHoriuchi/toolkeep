package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/admin"
	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/mcpproxy"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/servers"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
	"github.com/hirapHoriuchi/toolkeep/internal/tokens"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

var ctx = context.Background()

type env struct {
	t      *testing.T
	db     *store.Store
	rules  *access.Engine
	tokens *tokens.Service
	url    string
	mail   *captureMail
}

// captureMail records recipients instead of sending, or fails like an SMTP outage.
type captureMail struct {
	mu   sync.Mutex
	fail bool
	to   []string
}

func (m *captureMail) Send(_ context.Context, to, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("smtp unavailable")
	}
	m.to = append(m.to, to)
	return nil
}

func (m *captureMail) setFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fail
}

func (m *captureMail) recipients() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string{}, m.to...)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testdb.New(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	box, _ := secret.NewBox(bytes.Repeat([]byte{3}, secret.KeySize))
	pages, _ := ui.New(logger)
	public, _ := url.Parse("http://gw.test")
	mail := &captureMail{}
	web, err := webauth.New(webauth.Options{Store: db, Box: box, Mailer: mail, UI: pages, PublicURL: public, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	rules := access.NewEngine(db, logger)
	if err := rules.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	pool := upstream.NewPool(nil, &mcp.Implementation{Name: "t", Version: "t"}, nil, logger)
	file := []upstream.ServerConfig{{Name: "fromfile", URL: "https://file.test/mcp", Source: upstream.SourceFile}}
	reg := servers.New(db, box, file, pool, logger)
	if err := reg.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	recorder := audit.NewRecorder(db, nil, logger)
	rctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { recorder.Run(rctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	personal := tokens.New(tokens.Options{Store: db, MCPURL: "http://gw.test/mcp", MaxAge: 90 * 24 * time.Hour, Logger: logger})
	api := admin.New(admin.Options{
		Store: db, Box: box, Auth: web, Rules: rules, Registry: reg, Pool: pool, Logger: logger,
		SealProviderSecret: web.SealProviderSecret, Audit: recorder, Tokens: personal,
	})
	ts := httptest.NewServer(api)
	t.Cleanup(ts.Close)
	return &env{t: t, db: db, rules: rules, tokens: personal, url: ts.URL, mail: mail}
}

// session signs a user in and returns their session cookie value.
func (e *env) session(u store.User) string {
	e.t.Helper()
	token := secret.NewToken()
	if err := e.db.CreateSession(ctx, secret.Hash(token), u.ID, store.SessionAuthenticated, time.Hour); err != nil {
		e.t.Fatal(err)
	}
	return token
}

func (e *env) root() store.User {
	e.t.Helper()
	tok := secret.NewToken()
	_ = e.db.SetSetupToken(ctx, secret.Hash(tok))
	u, err := e.db.CreateRoot(ctx, secret.Hash(tok), "root@example.com", "x")
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// do sends a JSON request as the session's user and decodes the answer into out.
func (e *env) do(session, method, path string, body any, out any) int {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		r = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, e.url+path, r)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "toolkeep_session", Value: session})
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestRequiresSignInAndPermission(t *testing.T) {
	e := newEnv(t)
	if code := e.do("", "GET", "/api/admin/me", nil, nil); code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", code)
	}
	u, _ := e.db.CreateUser(ctx, "plain@example.com", "")
	if code := e.do(e.session(u), "GET", "/api/admin/me", nil, nil); code != http.StatusForbidden {
		t.Errorf("user without admin:AccessUI: %d", code)
	}
}

func TestPartialAdmin(t *testing.T) {
	e := newEnv(t)
	u, _ := e.db.CreateUser(ctx, "groups-admin@example.com", "")
	err := e.db.ApplyAccess(ctx, store.AccessConfig{
		Policies: []store.PolicyConfig{{Name: "GroupAdmin", Document: json.RawMessage(
			`{"statements":[{"effect":"Allow","actions":["admin:AccessUI","admin:ManageGroups","admin:ManagePolicies"],"resources":["mgw:admin"]}]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "GroupAdmin", User: u.Email}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.rules.Reload(ctx)
	s := e.session(u)

	var me struct{ Actions []string }
	e.do(s, "GET", "/api/admin/me", nil, &me)
	if strings.Contains(strings.Join(me.Actions, ","), "ManageServers") {
		t.Errorf("me lists actions the user lacks: %v", me.Actions)
	}
	if code := e.do(s, "GET", "/api/admin/groups", nil, nil); code != http.StatusOK {
		t.Errorf("allowed area: %d", code)
	}
	if code := e.do(s, "GET", "/api/admin/servers", nil, nil); code != http.StatusForbidden {
		t.Errorf("servers without permission: %d", code)
	}
	// Names for pickers are available without managing users.
	var dir struct {
		Users []struct{ Email string }
	}
	if code := e.do(s, "GET", "/api/admin/directory", nil, &dir); code != http.StatusOK || len(dir.Users) == 0 {
		t.Errorf("directory: %d %+v", code, dir)
	}

	// Granting AdministratorAccess is reserved for root.
	var policies []store.Policy
	e.do(s, "GET", "/api/admin/policies", nil, &policies)
	var adminID string
	for _, p := range policies {
		if p.Name == "AdministratorAccess" {
			adminID = p.ID
		}
	}
	code := e.do(s, "PUT", "/api/admin/attachments", map[string]any{
		"policyId": adminID, "principalType": "user", "principalId": u.ID, "attached": true,
	}, nil)
	if code != http.StatusForbidden {
		t.Errorf("non-root granted AdministratorAccess: %d", code)
	}
}

// TestPartialAdminCannotEscalate covers the indirect ways to widen administrative rights:
// writing a wider policy, joining a group that has one, or removing a Deny.
func TestPartialAdminCannotEscalate(t *testing.T) {
	e := newEnv(t)
	u, _ := e.db.CreateUser(ctx, "partial@example.com", "")
	other, _ := e.db.CreateUser(ctx, "other@example.com", "")
	err := e.db.ApplyAccess(ctx, store.AccessConfig{
		Groups: []store.GroupConfig{{Name: "admins", Members: []string{other.Email}}, {Name: "plain", Members: []string{}}},
		Policies: []store.PolicyConfig{
			{Name: "Partial", Document: json.RawMessage(`{"statements":[{"effect":"Allow","actions":["admin:AccessUI","admin:ManageGroups","admin:ManagePolicies","admin:ManageSSO","admin:ManageUsers"],"resources":["mgw:admin"]}]}`)},
			{Name: "NoAudit", Document: json.RawMessage(`{"statements":[{"effect":"Deny","actions":["admin:ViewAuditLog"],"resources":["*"]}]}`)},
			{Name: "Tools", Document: json.RawMessage(`{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["mgw:tool/x/*"]}]}`)},
		},
		Attachments: []store.AttachmentConfig{
			{Policy: "Partial", User: u.Email}, {Policy: "NoAudit", User: u.Email},
			{Policy: "AdministratorAccess", Group: "admins"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.rules.Reload(ctx)
	s := e.session(u)
	ids := map[string]string{}
	var policies []store.Policy
	e.do(s, "GET", "/api/admin/policies", nil, &policies)
	for _, p := range policies {
		ids[p.Name] = p.ID
	}
	var groups []store.Group
	e.do(s, "GET", "/api/admin/groups", nil, &groups)
	for _, g := range groups {
		ids["group:"+g.Name] = g.ID
	}

	wide := map[string]any{"name": "Everything", "document": json.RawMessage(`{"statements":[{"effect":"Allow","actions":["*"],"resources":["*"]}]}`)}
	checks := []struct {
		name, method, path string
		body               any
	}{
		{"create a wildcard policy", "POST", "/api/admin/policies", wide},
		{"widen an own policy", "PUT", "/api/admin/policies/" + ids["Partial"], wide},
		{"delete an admin Deny", "DELETE", "/api/admin/policies/" + ids["NoAudit"], nil},
		{"detach an admin Deny", "PUT", "/api/admin/attachments", map[string]any{"policyId": ids["NoAudit"], "principalType": "user", "principalId": u.ID, "attached": false}},
		{"join an admin group", "PUT", "/api/admin/groups/" + ids["group:admins"], map[string]any{"name": "admins", "members": []string{other.ID, u.ID}}},
		{"delete an admin group", "DELETE", "/api/admin/groups/" + ids["group:admins"], nil},
		{"add an identity provider", "POST", "/api/admin/providers", map[string]any{"kind": "oidc", "name": "evil", "issuer": "https://idp.test", "clientId": "c", "clientSecret": "s", "enabled": true}},
	}
	for _, c := range checks {
		if code := e.do(s, c.method, c.path, c.body, nil); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", c.name, code)
		}
	}
	if code := e.do(s, "POST", "/api/admin/policies", map[string]any{"name": "toolset-x", "document": json.RawMessage(`{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["*"]}]}`)}, nil); code != http.StatusBadRequest {
		t.Errorf("reserved policy name: %d", code)
	}

	// Work that does not touch administration stays possible.
	if code := e.do(s, "PUT", "/api/admin/policies/"+ids["Tools"], map[string]any{"name": "Tools", "document": json.RawMessage(`{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["*"]}]}`)}, nil); code != http.StatusOK {
		t.Errorf("tool policy update: %d", code)
	}
	if code := e.do(s, "PUT", "/api/admin/groups/"+ids["group:plain"], map[string]any{"name": "plain", "members": []string{u.ID}}, nil); code != http.StatusOK {
		t.Errorf("plain group update: %d", code)
	}
	root := e.root()
	if code := e.do(s, "PATCH", "/api/admin/users/"+root.ID, map[string]any{"disabled": true}, nil); code != http.StatusForbidden {
		t.Errorf("disabling root: %d", code)
	}
}

func TestMatrixGrantsToolset(t *testing.T) {
	e := newEnv(t)
	s := e.session(e.root())
	member, _ := e.db.CreateUser(ctx, "member@example.com", "")

	var created struct{ ID string }
	if code := e.do(s, "POST", "/api/admin/toolsets", map[string]any{"name": "wiki-read", "items": []string{"wiki/get_*"}}, &created); code != http.StatusOK {
		t.Fatalf("create toolset: %d", code)
	}
	if code := e.do(s, "POST", "/api/admin/toolsets", map[string]any{"name": "bad", "items": []string{"no-slash"}}, nil); code != http.StatusBadRequest {
		t.Errorf("invalid item accepted: %d", code)
	}
	var group struct{ ID string }
	e.do(s, "POST", "/api/admin/groups", map[string]any{"name": "readers", "members": []string{member.ID}}, &group)

	var toolsets []struct {
		ID       string
		PolicyID string `json:"policyId"`
	}
	e.do(s, "GET", "/api/admin/toolsets", nil, &toolsets)
	if len(toolsets) != 1 || toolsets[0].PolicyID == "" {
		t.Fatalf("toolsets = %+v", toolsets)
	}
	if code := e.do(s, "PUT", "/api/admin/attachments", map[string]any{
		"policyId": toolsets[0].PolicyID, "principalType": "group", "principalId": group.ID, "attached": true,
	}, nil); code != http.StatusNoContent {
		t.Fatalf("tick matrix cell: %d", code)
	}
	if !e.rules.CanUseTool(member.ID, mcpproxy.Entry{Server: "wiki", Original: "get_page"}) {
		t.Error("tool set not granted through the matrix")
	}
	if e.rules.CanUseTool(member.ID, mcpproxy.Entry{Server: "wiki", Original: "edit_page"}) {
		t.Error("granted more than the tool set")
	}

	// The matrix shows the ticked cell, and that a whole-server policy already covers it.
	var policy struct{ ID string }
	e.do(s, "POST", "/api/admin/policies", map[string]any{"name": "WikiAll",
		"document": json.RawMessage(`{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["mgw:server/wiki"]}]}`)}, &policy)
	e.do(s, "PUT", "/api/admin/attachments", map[string]any{"policyId": policy.ID, "principalType": "group", "principalId": group.ID, "attached": true}, nil)
	var matrix struct {
		Cells []struct {
			GroupID  string `json:"groupId"`
			Attached bool
			Via      []string
			Full     bool
		}
	}
	if code := e.do(s, "GET", "/api/admin/matrix", nil, &matrix); code != http.StatusOK {
		t.Fatalf("matrix: %d", code)
	}
	if len(matrix.Cells) != 1 || !matrix.Cells[0].Attached || !matrix.Cells[0].Full ||
		len(matrix.Cells[0].Via) != 1 || matrix.Cells[0].Via[0] != "WikiAll" {
		t.Errorf("matrix = %+v", matrix)
	}
	e.do(s, "PUT", "/api/admin/attachments", map[string]any{"policyId": policy.ID, "principalType": "group", "principalId": group.ID, "attached": false}, nil)

	// Renaming the tool set keeps the grant.
	e.do(s, "PUT", "/api/admin/toolsets/"+created.ID, map[string]any{"name": "wiki-readers", "items": []string{"wiki/get_*"}}, nil)
	if !e.rules.CanUseTool(member.ID, mcpproxy.Entry{Server: "wiki", Original: "get_page"}) {
		t.Error("renaming the tool set dropped the grant")
	}
	// Deleting it removes the grant.
	e.do(s, "DELETE", "/api/admin/toolsets/"+created.ID, nil, nil)
	if e.rules.CanUseTool(member.ID, mcpproxy.Entry{Server: "wiki", Original: "get_page"}) {
		t.Error("deleting the tool set kept the grant")
	}
}

func TestServerRegistration(t *testing.T) {
	e := newEnv(t)
	s := e.session(e.root())
	input := map[string]any{
		"name": "wiki", "url": "https://wiki.test/mcp", "timeout": "30s",
		"secrets": map[string]any{"headers": map[string]string{"Authorization": "Bearer dummy-secret"}},
	}
	if code := e.do(s, "POST", "/api/admin/servers", input, nil); code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	var list []map[string]any
	e.do(s, "GET", "/api/admin/servers", nil, &list)
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "dummy-secret") {
		t.Error("secret header value returned by the API")
	}
	if !strings.Contains(string(raw), `"secretHeaderKeys":["Authorization"]`) {
		t.Errorf("secret header name not listed: %s", raw)
	}
	if code := e.do(s, "PUT", "/api/admin/servers/fromfile", map[string]any{"url": "https://x.test/mcp"}, nil); code != http.StatusConflict {
		t.Errorf("editing a file-defined server: %d", code)
	}
	if code := e.do(s, "POST", "/api/admin/servers", map[string]any{"name": "Bad_Name", "url": "https://x.test"}, nil); code != http.StatusBadRequest {
		t.Errorf("invalid name: %d", code)
	}
	if code := e.do(s, "POST", "/api/admin/servers", map[string]any{"name": "evil", "url": "https://x.test", "headers": map[string]string{"Host": "a"}}, nil); code != http.StatusBadRequest {
		t.Errorf("reserved header: %d", code)
	}
	// Editing without secrets keeps them.
	if code := e.do(s, "PUT", "/api/admin/servers/wiki", map[string]any{"url": "https://wiki.test/mcp", "timeout": "10s"}, nil); code != http.StatusOK {
		t.Fatalf("edit: %d", code)
	}
	e.do(s, "GET", "/api/admin/servers", nil, &list)
	raw, _ = json.Marshal(list)
	if !strings.Contains(string(raw), `"secretHeaderKeys":["Authorization"]`) {
		t.Errorf("after edit: %s", raw)
	}
	// Moving the server elsewhere drops its secrets and its users' credentials, so
	// neither is ever sent to the new destination.
	user, _ := e.db.CreateUser(ctx, "conn@example.com", "")
	if err := e.db.SaveConnection(ctx, store.Connection{UserID: user.ID, Server: "wiki", Kind: store.ConnectionHeaders, Secret: []byte("sealed")}, 1); err != nil {
		t.Fatal(err)
	}
	if code := e.do(s, "PUT", "/api/admin/servers/wiki", map[string]any{"url": "https://elsewhere.test/mcp"}, nil); code != http.StatusOK {
		t.Fatalf("move: %d", code)
	}
	e.do(s, "GET", "/api/admin/servers", nil, &list)
	raw, _ = json.Marshal(list)
	if strings.Contains(string(raw), "Authorization") {
		t.Errorf("secret kept after the URL changed: %s", raw)
	}
	if _, err := e.db.Connection(ctx, user.ID, "wiki"); err == nil {
		t.Error("user credential kept after the URL changed")
	}

	// Secrets are updated per kind: a new client secret keeps the secret headers.
	oauth := map[string]any{
		"name": "ads", "url": "https://ads.test/mcp",
		"auth":    map[string]any{"type": "oauth_client", "clientId": "cid", "authorizationServer": "https://as.test"},
		"secrets": map[string]any{"headers": map[string]string{"X-Extra": "dummy-h"}, "clientSecret": "dummy-1"},
	}
	if code := e.do(s, "POST", "/api/admin/servers", oauth, nil); code != http.StatusOK {
		t.Fatalf("register oauth_client: %d", code)
	}
	oauth["secrets"] = map[string]any{"clientSecret": "dummy-2"}
	if code := e.do(s, "PUT", "/api/admin/servers/ads", oauth, nil); code != http.StatusOK {
		t.Fatalf("rotate client secret: %d", code)
	}
	e.do(s, "GET", "/api/admin/servers", nil, &list)
	raw, _ = json.Marshal(list)
	if !strings.Contains(string(raw), `"secretHeaderKeys":["X-Extra"]`) || !strings.Contains(string(raw), `"hasClientSecret":true`) {
		t.Errorf("partial secret update lost a secret: %s", raw)
	}
	if code := e.do(s, "DELETE", "/api/admin/servers/wiki", nil, nil); code != http.StatusNoContent {
		t.Errorf("delete: %d", code)
	}
}

func TestProviders(t *testing.T) {
	e := newEnv(t)
	s := e.session(e.root())
	var out struct {
		ID          string
		RedirectURI string `json:"redirectUri"`
	}
	code := e.do(s, "POST", "/api/admin/providers", map[string]any{
		"kind": "microsoft", "name": "M365", "tenant": "11111111-2222-3333-4444-555555555555",
		"clientId": "cid", "clientSecret": "dummy", "enabled": true,
	}, &out)
	if code != http.StatusOK || out.RedirectURI != "http://gw.test/login/sso/callback" {
		t.Fatalf("create: %d %+v", code, out)
	}
	if code := e.do(s, "POST", "/api/admin/providers", map[string]any{"kind": "microsoft", "name": "x", "tenant": "common", "clientId": "c", "clientSecret": "s"}, nil); code != http.StatusBadRequest {
		t.Errorf("multi-tenant issuer accepted: %d", code)
	}
	var list []map[string]any
	e.do(s, "GET", "/api/admin/providers", nil, &list)
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "dummy") || !strings.Contains(string(raw), "login.microsoftonline.com/11111111") {
		t.Errorf("providers = %s", raw)
	}

	// An SSO administrator who is not root may rename or disable, but not re-point.
	u, _ := e.db.CreateUser(ctx, "sso-admin@example.com", "")
	err := e.db.ApplyAccess(ctx, store.AccessConfig{
		Policies:    []store.PolicyConfig{{Name: "SSO", Document: json.RawMessage(`{"statements":[{"effect":"Allow","actions":["admin:AccessUI","admin:ManageSSO"],"resources":["mgw:admin"]}]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "SSO", User: u.Email}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.rules.Reload(ctx)
	us := e.session(u)
	same := map[string]any{"kind": "microsoft", "name": "Renamed", "tenant": "11111111-2222-3333-4444-555555555555", "clientId": "cid", "enabled": false}
	if code := e.do(us, "PUT", "/api/admin/providers/"+out.ID, same, nil); code != http.StatusOK {
		t.Errorf("rename and disable: %d", code)
	}
	same["enabled"] = true
	if code := e.do(us, "PUT", "/api/admin/providers/"+out.ID, same, nil); code != http.StatusForbidden {
		t.Errorf("enabling: %d", code)
	}
	same["enabled"], same["tenant"] = false, "99999999-2222-3333-4444-555555555555"
	if code := e.do(us, "PUT", "/api/admin/providers/"+out.ID, same, nil); code != http.StatusForbidden {
		t.Errorf("changing the tenant: %d", code)
	}
}

func TestUsers(t *testing.T) {
	e := newEnv(t)
	root := e.root()
	s := e.session(root)
	var created struct{ ID string }
	if code := e.do(s, "POST", "/api/admin/users", map[string]string{"email": "new@example.com"}, &created); code != http.StatusOK {
		t.Fatalf("add: %d", code)
	}
	if code := e.do(s, "POST", "/api/admin/users", map[string]string{"email": "New@Example.com"}, nil); code != http.StatusConflict {
		t.Errorf("duplicate: %d", code)
	}
	if code := e.do(s, "POST", "/api/admin/users", map[string]string{"email": "Name <x@example.com>"}, nil); code != http.StatusBadRequest {
		t.Errorf("display-name form accepted: %d", code)
	}
	if code := e.do(s, "PATCH", "/api/admin/users/"+created.ID, map[string]any{"disabled": true}, nil); code != http.StatusNoContent {
		t.Errorf("disable: %d", code)
	}
	if code := e.do(s, "PATCH", "/api/admin/users/"+root.ID, map[string]any{"disabled": true}, nil); code != http.StatusConflict {
		t.Errorf("disabling yourself: %d", code)
	}
}

func TestPasswordLinks(t *testing.T) {
	e := newEnv(t)
	root := e.root()
	s := e.session(root)
	type userRow struct{ ID, Email, Password string }
	list := func() map[string]userRow {
		var rows []userRow
		if code := e.do(s, "GET", "/api/admin/users", nil, &rows); code != http.StatusOK {
			t.Fatalf("list: %d", code)
		}
		out := map[string]userRow{}
		for _, r := range rows {
			out[r.Email] = r
		}
		return out
	}

	var ann struct{ ID string }
	if code := e.do(s, "POST", "/api/admin/users", map[string]any{"email": "ann@example.com", "invite": true}, &ann); code != http.StatusOK {
		t.Fatalf("add with invitation: %d", code)
	}
	if got := e.mail.recipients(); len(got) != 1 || got[0] != "ann@example.com" {
		t.Errorf("invitation recipients: %v", got)
	}
	if users := list(); users["ann@example.com"].Password != store.PasswordInvited || users["root@example.com"].Password != store.PasswordSet {
		t.Errorf("password states: %+v", users)
	}

	// When mail cannot be sent, the user still exists but no invitation is pending.
	e.mail.setFail(true)
	if code := e.do(s, "POST", "/api/admin/users", map[string]any{"email": "bob@example.com", "invite": true}, nil); code != http.StatusBadGateway {
		t.Errorf("add while SMTP is down: %d", code)
	}
	bob, ok := list()["bob@example.com"]
	if !ok || bob.Password != "" {
		t.Errorf("bob after failed invitation: %+v (exists %v)", bob, ok)
	}
	if code := e.do(s, "POST", "/api/admin/users/"+bob.ID+"/password-link", nil, nil); code != http.StatusBadGateway {
		t.Errorf("link while SMTP is down: %d", code)
	}
	e.mail.setFail(false)

	var sent struct{ Purpose string }
	if code := e.do(s, "POST", "/api/admin/users/"+bob.ID+"/password-link", nil, &sent); code != http.StatusOK || sent.Purpose != store.PasswordInvite {
		t.Errorf("resend: %d %+v", code, sent)
	}
	if code := e.do(s, "POST", "/api/admin/users/"+root.ID+"/password-link", nil, nil); code != http.StatusForbidden {
		t.Errorf("link for root: %d", code)
	}

	// A partial administrator may invite ordinary users, but not open a new way into an
	// administrator's account.
	helper, _ := e.db.CreateUser(ctx, "helper@example.com", "")
	boss, _ := e.db.CreateUser(ctx, "boss@example.com", "")
	err := e.db.ApplyAccess(ctx, store.AccessConfig{
		Policies: []store.PolicyConfig{{Name: "UserAdmin", Document: json.RawMessage(
			`{"statements":[{"effect":"Allow","actions":["admin:AccessUI","admin:ManageUsers"],"resources":["mgw:admin"]}]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "UserAdmin", User: helper.Email}, {Policy: "AdministratorAccess", User: boss.Email}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.rules.Reload(ctx)
	hs := e.session(helper)
	if code := e.do(hs, "POST", "/api/admin/users/"+boss.ID+"/password-link", nil, nil); code != http.StatusForbidden {
		t.Errorf("partial admin sent a link to an administrator: %d", code)
	}
	if code := e.do(hs, "POST", "/api/admin/users/"+ann.ID+"/password-link", nil, nil); code != http.StatusOK {
		t.Errorf("partial admin inviting an ordinary user: %d", code)
	}

	// Resetting second factors follows the same rule, and root's are reset from the shell.
	if _, err := e.db.AddFactor(ctx, ann.ID, store.FactorTOTP, "phone", nil, nil); err != nil {
		t.Fatal(err)
	}
	if code := e.do(hs, "PATCH", "/api/admin/users/"+boss.ID, map[string]any{"resetFactors": true}, nil); code != http.StatusForbidden {
		t.Errorf("partial admin reset an administrator's factors: %d", code)
	}
	if code := e.do(s, "PATCH", "/api/admin/users/"+root.ID, map[string]any{"resetFactors": true}, nil); code != http.StatusForbidden {
		t.Errorf("reset root's factors: %d", code)
	}
	if code := e.do(hs, "PATCH", "/api/admin/users/"+ann.ID, map[string]any{"resetFactors": true}, nil); code != http.StatusNoContent {
		t.Errorf("reset an ordinary user's factors: %d", code)
	}
	if f, _ := e.db.Factors(ctx, ann.ID); len(f) != 0 {
		t.Errorf("factors after reset: %+v", f)
	}

	// The operation is audited under its own name.
	var got struct{ Events []store.AuditEvent }
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		e.do(s, "GET", "/api/admin/audit?action=admin.users.password-link.create", nil, &got)
		if len(got.Events) >= 5 {
			break
		}
	}
	if len(got.Events) < 5 {
		t.Errorf("password link events: %+v", got.Events)
	}
}

func TestAuditLog(t *testing.T) {
	e := newEnv(t)
	s := e.session(e.root())
	if code := e.do(s, "POST", "/api/admin/groups", map[string]any{"name": "audited", "members": []string{}}, nil); code != http.StatusOK {
		t.Fatalf("create group: %d", code)
	}
	type page struct {
		Events []store.AuditEvent
		More   bool
	}
	var got page
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.do(s, "GET", "/api/admin/audit?action=admin.groups", nil, &got)
		if len(got.Events) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(got.Events) != 1 {
		t.Fatalf("events = %+v", got.Events)
	}
	ev := got.Events[0]
	if ev.Action != "admin.groups.create" || ev.Target != "audited" || ev.ActorEmail != "root@example.com" || ev.Outcome != audit.OK {
		t.Errorf("event = %+v", ev)
	}

	// Viewing the log needs its own permission.
	u, _ := e.db.CreateUser(ctx, "viewer@example.com", "")
	_ = e.db.ApplyAccess(ctx, store.AccessConfig{
		Policies:    []store.PolicyConfig{{Name: "UIOnly", Document: json.RawMessage(`{"statements":[{"effect":"Allow","actions":["admin:AccessUI"],"resources":["mgw:admin"]}]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "UIOnly", User: u.Email}},
	}, false)
	_ = e.rules.Reload(ctx)
	if code := e.do(e.session(u), "GET", "/api/admin/audit", nil, nil); code != http.StatusForbidden {
		t.Errorf("audit without admin:ViewAuditLog: %d", code)
	}
}

// grant attaches a policy allowing actions on the admin resource to a user.
func (e *env) grant(u store.User, policy string, actions ...string) {
	e.t.Helper()
	doc, _ := json.Marshal(map[string]any{"statements": []map[string]any{{"effect": "Allow", "actions": actions, "resources": []string{"mgw:admin"}}}})
	err := e.db.ApplyAccess(ctx, store.AccessConfig{
		Policies:    []store.PolicyConfig{{Name: policy, Document: doc}},
		Attachments: []store.AttachmentConfig{{Policy: policy, User: u.Email}},
	}, false)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = e.rules.Reload(ctx)
}

// auditEvents waits for the audit log to hold events of an action.
func (e *env) auditEvents(session, action string) []store.AuditEvent {
	e.t.Helper()
	var got struct{ Events []store.AuditEvent }
	deadline := time.Now().Add(5 * time.Second)
	for len(got.Events) == 0 && time.Now().Before(deadline) {
		e.do(session, "GET", "/api/admin/audit?action="+action+"&outcome=ok", nil, &got)
		time.Sleep(50 * time.Millisecond)
	}
	return got.Events
}

func TestUserTokens(t *testing.T) {
	e := newEnv(t)
	s := e.session(e.root())
	u, _ := e.db.CreateUser(ctx, "ben@example.com", "")

	// Root issues a token; it is shown once, with the URL to connect to.
	var issued struct {
		Token  string `json:"token"`
		MCPURL string `json:"mcpUrl"`
		Info   struct{ ID, Name string }
	}
	if code := e.do(s, "POST", "/api/admin/users/"+u.ID+"/tokens", map[string]any{"name": "laptop", "days": 30}, &issued); code != http.StatusOK ||
		!strings.HasPrefix(issued.Token, tokens.Prefix) || issued.MCPURL != "http://gw.test/mcp" || issued.Info.Name != "laptop" {
		t.Fatalf("issue: %d %+v", code, issued)
	}
	if info, err := e.tokens.Verify(ctx, issued.Token); err != nil || info.UserID != u.ID {
		t.Fatalf("verify = %+v, %v", info, err)
	}

	var list struct {
		Enabled     bool
		MCPURL      string `json:"mcpUrl"`
		Days        []int
		DefaultDays int
		Tokens      []map[string]any
	}
	if code := e.do(s, "GET", "/api/admin/users/"+u.ID+"/tokens", nil, &list); code != http.StatusOK || !list.Enabled ||
		list.DefaultDays != 30 || len(list.Days) != 3 || list.MCPURL != issued.MCPURL || len(list.Tokens) != 1 ||
		list.Tokens[0]["id"] != issued.Info.ID || list.Tokens[0]["name"] != "laptop" {
		t.Fatalf("list: %d %+v", code, list)
	}
	for _, k := range []string{"hash", "token", "tokenHash"} {
		if _, ok := list.Tokens[0][k]; ok {
			t.Errorf("list exposes %s", k)
		}
	}

	// The audit log records the issuance, never the token.
	events := e.auditEvents(s, "admin.users.tokens.create")
	if len(events) != 1 || events[0].Target != u.ID || strings.Contains(string(events[0].Details), tokens.Prefix) ||
		!strings.Contains(string(events[0].Details), "laptop") {
		t.Errorf("issue audit events = %+v", events)
	}

	// Refused targets and input.
	root, _ := e.db.UserByEmail(ctx, "root@example.com")
	off, _ := e.db.CreateUser(ctx, "off@example.com", "")
	_ = e.db.SetUserDisabled(ctx, off.ID, true)
	for _, c := range []struct {
		id   string
		body map[string]any
		want int
	}{
		{root.ID, map[string]any{"name": "x", "days": 7}, http.StatusConflict},
		{off.ID, map[string]any{"name": "x", "days": 7}, http.StatusConflict},
		{"not-a-uuid", map[string]any{"name": "x", "days": 7}, http.StatusNotFound},
		{u.ID, map[string]any{"name": "", "days": 7}, http.StatusBadRequest},
		{u.ID, map[string]any{"name": "x", "days": 365}, http.StatusBadRequest},
		{u.ID, map[string]any{"name": "x", "days": 7, "extra": 1}, http.StatusBadRequest},
	} {
		if code := e.do(s, "POST", "/api/admin/users/"+c.id+"/tokens", c.body, nil); code != c.want {
			t.Errorf("issue %s %v: %d, want %d", c.id, c.body, code, c.want)
		}
	}

	// Revoking: only through the token's own user.
	other, _ := e.db.CreateUser(ctx, "cat@example.com", "")
	if code := e.do(s, "DELETE", "/api/admin/users/"+other.ID+"/tokens/"+issued.Info.ID, nil, nil); code != http.StatusNotFound {
		t.Errorf("revoke through another user: %d", code)
	}
	if code := e.do(s, "DELETE", "/api/admin/users/"+u.ID+"/tokens/"+issued.Info.ID, nil, nil); code != http.StatusNoContent {
		t.Errorf("revoke: %d", code)
	}
	if _, err := e.tokens.Verify(ctx, issued.Token); err == nil {
		t.Error("token still works after an administrator revoked it")
	}
	if code := e.do(s, "GET", "/api/admin/users/not-a-uuid/tokens", nil, nil); code != http.StatusNotFound {
		t.Errorf("malformed user id: %d", code)
	}
	// Revocations are audited under their own action, not as deleting the user.
	if events := e.auditEvents(s, "admin.users.tokens.delete"); len(events) != 1 || events[0].Target != u.ID+"/"+issued.Info.ID {
		t.Errorf("revoke audit events = %+v", events)
	}
}

func TestIssuingTokensNeedsItsOwnPermission(t *testing.T) {
	e := newEnv(t)
	e.root()
	plain, _ := e.db.CreateUser(ctx, "plain@example.com", "")
	issue := func(session string, target store.User) int {
		return e.do(session, "POST", "/api/admin/users/"+target.ID+"/tokens", map[string]any{"name": "x", "days": 7}, nil)
	}

	// Managing users is not enough to issue tokens, which act as their user.
	manager, _ := e.db.CreateUser(ctx, "manager@example.com", "")
	e.grant(manager, "Managers", "admin:AccessUI", "admin:ManageUsers")
	if code := issue(e.session(manager), plain); code != http.StatusForbidden {
		t.Errorf("issue without admin:IssueTokens: %d", code)
	}
	if code := e.do(e.session(manager), "GET", "/api/admin/users/"+plain.ID+"/tokens", nil, nil); code != http.StatusOK {
		t.Errorf("list with admin:ManageUsers: %d", code)
	}

	// Nor is it enough to issue one for yourself.
	if code := issue(e.session(manager), manager); code != http.StatusForbidden {
		t.Errorf("issue for oneself without admin:IssueTokens: %d", code)
	}

	// An issuer may issue for ordinary users and for themselves, but not for anyone
	// else with administrative rights: that would let them act as a more privileged
	// administrator.
	issuer, _ := e.db.CreateUser(ctx, "issuer@example.com", "")
	e.grant(issuer, "Issuers", "admin:AccessUI", "admin:ManageUsers", "admin:IssueTokens")
	s := e.session(issuer)
	if code := issue(s, plain); code != http.StatusOK {
		t.Errorf("issue for an ordinary user: %d", code)
	}
	if code := issue(s, issuer); code != http.StatusOK {
		t.Errorf("issue for oneself: %d", code)
	}
	if list, _ := e.db.PersonalTokens(ctx, issuer.ID); len(list) != 1 {
		t.Errorf("own tokens = %+v", list)
	}
	if code := issue(s, manager); code != http.StatusForbidden {
		t.Errorf("issue for another administrator: %d", code)
	}
	if list, _ := e.db.PersonalTokens(ctx, manager.ID); len(list) != 0 {
		t.Errorf("refused issuance created tokens: %+v", list)
	}

	// Viewing the token list needs admin:ManageUsers.
	viewer, _ := e.db.CreateUser(ctx, "viewer@example.com", "")
	e.grant(viewer, "UIOnly", "admin:AccessUI")
	if code := e.do(e.session(viewer), "GET", "/api/admin/users/"+plain.ID+"/tokens", nil, nil); code != http.StatusForbidden {
		t.Errorf("list without admin:ManageUsers: %d", code)
	}
}
