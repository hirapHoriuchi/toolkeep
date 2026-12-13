package oauthserver_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/oauthserver"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

const redirect = "http://127.0.0.1:5000/cb"

type env struct {
	t      *testing.T
	db     *store.Store
	srv    *oauthserver.Server
	url    string
	client *http.Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testdb.New(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	box, _ := secret.NewBox(bytes.Repeat([]byte{2}, secret.KeySize))
	pages, _ := ui.New(logger)
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	public, _ := url.Parse(ts.URL)
	web, err := webauth.New(webauth.Options{Store: db, Box: box, UI: pages, PublicURL: public, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	web.Routes(mux)
	srv := oauthserver.New(oauthserver.Options{Store: db, UI: pages, Auth: web, PublicURL: public, MCPPath: "/mcp", Logger: logger})
	srv.Routes(mux)
	jar, _ := cookiejar.New(nil)
	return &env{t: t, db: db, srv: srv, url: ts.URL, client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// signIn plants a browser session for a new user directly in the store.
func (e *env) signIn(email string, root bool) store.User {
	e.t.Helper()
	ctx := context.Background()
	var u store.User
	var err error
	if root {
		tok := secret.NewToken()
		_ = e.db.SetSetupToken(ctx, secret.Hash(tok))
		u, err = e.db.CreateRoot(ctx, secret.Hash(tok), email, "x")
		if err == nil {
			_, err = e.db.AddFactor(ctx, u.ID, store.FactorEmailOTP, "mail", nil, nil)
		}
	} else {
		u, err = e.db.CreateUser(ctx, email, "")
	}
	if err != nil {
		e.t.Fatal(err)
	}
	token := secret.NewToken()
	if err := e.db.CreateSession(ctx, secret.Hash(token), u.ID, store.SessionAuthenticated, time.Hour); err != nil {
		e.t.Fatal(err)
	}
	base, _ := url.Parse(e.url)
	e.client.Jar.SetCookies(base, []*http.Cookie{{Name: "toolkeep_session", Value: token, Path: "/"}})
	return u
}

func (e *env) register() string {
	e.t.Helper()
	resp, err := e.client.Post(e.url+"/oauth/register", "application/json",
		strings.NewReader(`{"client_name":"Test","redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		ClientID string `json:"client_id"`
	}
	if resp.StatusCode != http.StatusCreated || json.NewDecoder(resp.Body).Decode(&out) != nil {
		e.t.Fatalf("register: %d", resp.StatusCode)
	}
	return out.ClientID
}

func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

const verifier = "dummy-verifier-dummy-verifier-dummy-verifier-1234"

func (e *env) authorize(clientID string, extra url.Values) *http.Response {
	e.t.Helper()
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"s1"},
		"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	resp, err := e.client.Get(e.url + "/oauth/authorize?" + q.Encode())
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// approve walks through consent, if it is still needed, and returns the code.
func (e *env) approve(clientID string) string {
	e.t.Helper()
	first := e.authorize(clientID, nil)
	if first.StatusCode == http.StatusFound {
		loc, _ := url.Parse(first.Header.Get("Location"))
		if c := loc.Query().Get("code"); c != "" {
			return c // consent was remembered
		}
	}
	if first.StatusCode != http.StatusOK {
		e.t.Fatalf("consent page: %d", first.StatusCode)
	}
	form := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"s1"},
		"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}, "decision": {"allow"},
	}
	resp, err := e.client.PostForm(e.url+"/oauth/authorize", form)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Query().Get("code") == "" || loc.Query().Get("state") != "s1" || loc.Query().Get("iss") != e.url {
		e.t.Fatalf("approve: %d %s", resp.StatusCode, loc)
	}
	return loc.Query().Get("code")
}

func (e *env) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	resp, err := e.client.PostForm(e.url+"/oauth/token", form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAuthorizationCodeFlow(t *testing.T) {
	e := newEnv(t)
	u := e.signIn("dana@example.com", false)
	client := e.register()
	code := e.approve(client)

	// A wrong verifier fails and burns the code.
	if status, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {strings.Repeat("x", 43)}}); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Errorf("wrong verifier: %d %v", status, out)
	}

	code = e.approve(client) // consent is remembered; this goes straight to a code
	status, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {verifier}})
	if status != http.StatusOK || out["token_type"] != "Bearer" || out["scope"] != "mcp" {
		t.Fatalf("token: %d %v", status, out)
	}
	access, _ := out["access_token"].(string)
	info, err := e.srv.Verify(context.Background(), access, nil)
	if err != nil || info.UserID != u.ID {
		t.Fatalf("verify: %+v %v", info, err)
	}

	// The code works only once.
	if status, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {verifier}}); status != http.StatusBadRequest {
		t.Errorf("code reuse: %d", status)
	}

	// Refresh rotates; the old refresh token is then rejected.
	refresh, _ := out["refresh_token"].(string)
	if status, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client}}); status != http.StatusOK || out["refresh_token"] == refresh {
		t.Errorf("refresh: %d %v", status, out)
	}
	if status, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client}}); status != http.StatusBadRequest {
		t.Errorf("refresh reuse: %d", status)
	}
}

func TestAuthorizeRejectsUnregisteredRedirect(t *testing.T) {
	e := newEnv(t)
	e.signIn("erin@example.com", false)
	client := e.register()
	resp := e.authorize(client, url.Values{"redirect_uri": {"https://evil.example/cb"}})
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Errorf("unregistered redirect: %d %q (must not redirect)", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestAuthorizeRequiresPKCE(t *testing.T) {
	e := newEnv(t)
	e.signIn("finn@example.com", false)
	client := e.register()
	resp := e.authorize(client, url.Values{"code_challenge_method": {"plain"}})
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_request" {
		t.Errorf("plain PKCE: %d %s", resp.StatusCode, loc)
	}
}

func TestAuthorizeRejectsForeignResource(t *testing.T) {
	e := newEnv(t)
	e.signIn("gwen@example.com", false)
	client := e.register()
	resp := e.authorize(client, url.Values{"resource": {"https://other.example/mcp"}})
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_target" {
		t.Errorf("foreign resource: %s", loc)
	}
}

func TestRootCannotAuthorizeClients(t *testing.T) {
	e := newEnv(t)
	e.signIn("root@example.com", true)
	client := e.register()
	if resp := e.authorize(client, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("root authorize: %d, want 403", resp.StatusCode)
	}
}

func TestSignedOutUserIsSentToLogin(t *testing.T) {
	e := newEnv(t)
	client := e.register()
	resp := e.authorize(client, nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=%2Foauth%2Fauthorize") {
		t.Errorf("signed out: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestVerifyRejectsUnknownToken(t *testing.T) {
	e := newEnv(t)
	if _, err := e.srv.Verify(context.Background(), "nope", nil); err == nil {
		t.Error("unknown token accepted")
	}
}
