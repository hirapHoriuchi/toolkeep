// Package e2e exercises a running gateway, started with the development compose stack
// and seeded by deploy/dev-seed.sh.
package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/testutil/oauthflow"
)

// Users registered by deploy/dev-seed.sh: seededUser may use every fake tool,
// limitedUser only fake/echo (deploy/dev-access.json).
const (
	seededUser  = "user@example.com"
	otherUser   = "other@example.com" // same rights as seededUser
	limitedUser = "limited@example.com"
	adminUser   = "admin@example.com" // AdministratorAccess
)

func gatewayURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("TOOLKEEP_E2E_URL")
	if url == "" {
		t.Skip("TOOLKEEP_E2E_URL not set")
	}
	return url
}

func base(t *testing.T) string {
	return strings.TrimSuffix(gatewayURL(t), "/mcp")
}

func connectAs(t *testing.T, email string) (*mcp.ClientSession, error) {
	t.Helper()
	transport, err := oauthflow.Transport(gatewayURL(t), email)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "toolkeep-e2e", Version: "test"}, nil)
	cs, err := client.Connect(ctx, transport, nil)
	if err == nil {
		t.Cleanup(func() { cs.Close() })
	}
	return cs, err
}

func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	cs, err := connectAs(t, seededUser)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

func TestUnauthenticatedRequestPointsToMetadata(t *testing.T) {
	resp, err := http.Post(gatewayURL(t), "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", resp.StatusCode)
	}
	if h := resp.Header.Get("WWW-Authenticate"); !strings.Contains(h, "resource_metadata=") {
		t.Errorf("WWW-Authenticate = %q", h)
	}
}

func TestMetadata(t *testing.T) {
	get := func(path string) map[string]any {
		resp, err := http.Get(base(t) + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	prm := get("/.well-known/oauth-protected-resource/mcp")
	if prm["resource"] != gatewayURL(t) {
		t.Errorf("resource = %v", prm["resource"])
	}
	asm := get("/.well-known/oauth-authorization-server")
	if asm["issuer"] != base(t) || asm["client_id_metadata_document_supported"] != true {
		t.Errorf("authorization server metadata = %v", asm)
	}
	if methods, _ := asm["code_challenge_methods_supported"].([]any); !slices.Contains(methods, any("S256")) {
		t.Errorf("PKCE S256 not advertised: %v", asm)
	}
}

func TestToolsAreNamespaced(t *testing.T) {
	cs := connect(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	for _, want := range []string{"fake__echo", "fake__add", "fake__sleep", "fake__fail"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing %s in %v", want, names)
		}
	}
}

func TestCallsAreForwarded(t *testing.T) {
	cs := connect(t)
	if out, isErr := call(t, cs, "fake__echo", map[string]any{"text": "hello"}); isErr || out != "hello" {
		t.Errorf("echo = %q (isError=%v)", out, isErr)
	}
	if out, isErr := call(t, cs, "fake__add", map[string]any{"a": 2, "b": 40}); isErr || out != "42" {
		t.Errorf("add = %q (isError=%v)", out, isErr)
	}
}

func TestUpstreamToolErrorPassesThrough(t *testing.T) {
	out, isErr := call(t, connect(t), "fake__fail", nil)
	if !isErr || out != "this tool always fails" {
		t.Errorf("fail = %q (isError=%v)", out, isErr)
	}
}

func TestUpstreamTimeoutIsReported(t *testing.T) {
	// deploy/dev-upstreams.json sets a 2s timeout for the fake upstream.
	start := time.Now()
	out, isErr := call(t, connect(t), "fake__sleep", map[string]any{"ms": 10000})
	if !isErr || !strings.Contains(out, "did not respond in time") {
		t.Errorf("sleep = %q (isError=%v)", out, isErr)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("timeout took %v", elapsed)
	}
}

func TestUnknownToolIsRejected(t *testing.T) {
	cs := connect(t)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "fake__nope"}); err == nil {
		t.Error("unknown tool call succeeded")
	}
}

func TestUnregisteredUserCannotConnect(t *testing.T) {
	_, err := connectAs(t, "stranger@example.com")
	if !errors.Is(err, oauthflow.ErrDenied) {
		t.Errorf("unregistered user: err = %v, want sign-in to be refused", err)
	}
}

func TestPoliciesLimitTools(t *testing.T) {
	cs, err := connectAs(t, limitedUser)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"fake__echo"}) {
		t.Errorf("limited user sees %v, want only fake__echo", names)
	}
	if out, isErr := call(t, cs, "fake__echo", map[string]any{"text": "ok"}); isErr || out != "ok" {
		t.Errorf("allowed tool: %q (isError=%v)", out, isErr)
	}
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "fake__add", Arguments: map[string]any{"a": 1, "b": 1}}); err == nil {
		t.Error("limited user called a tool outside the policy")
	}
}

// Agent Skills are served as skill:// resources to those whose policies allow them;
// the limited user gets the dummy skill through the echo-only tool set.
func TestSkillsFollowPolicies(t *testing.T) {
	cs, err := connectAs(t, limitedUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cs.InitializeResult().Capabilities.Extensions["io.modelcontextprotocol/skills"]; !ok {
		t.Fatalf("skills extension not declared: %+v", cs.InitializeResult().Capabilities)
	}
	res, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "skill://echo-guide/SKILL.md"})
	if err != nil || len(res.Contents) != 1 || !strings.Contains(res.Contents[0].Text, "name: echo-guide") {
		t.Fatalf("read skill: %v %+v", err, res)
	}
	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "skill://echo-guide/../../etc/passwd"}); err == nil {
		t.Error("read outside the skill")
	}
}

var connectLink = regexp.MustCompile(`open (\S+/connections/\S+/connect)`)

// whoami calls server's whoami tool, or its connect placeholder while no one has
// connected yet, and returns the text and whether it was an error.
func whoami(t *testing.T, cs *mcp.ClientSession, server string) (string, bool) {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	name := server + "__toolkeep_connect"
	for _, tool := range res.Tools {
		if tool.Name == server+"__whoami" {
			name = tool.Name
		}
	}
	return call(t, cs, name, nil)
}

// waitForTool polls until the tool appears; the gateway lists a per-user server's tools
// once someone has connected.
func waitForTool(t *testing.T, cs *mcp.ClientSession, name string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			if tool.Name == name {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("tool %s never appeared", name)
}

func TestPerUserOAuthConnection(t *testing.T) {
	ctx := context.Background()
	cs := connect(t)

	// Not connected yet: the tool answers with the page to connect.
	out, isErr := whoami(t, cs, "fakeauth")
	m := connectLink.FindStringSubmatch(out)
	if !isErr || m == nil {
		t.Fatalf("before connecting: %q (isError=%v)", out, isErr)
	}

	browser := oauthflow.NewBrowser(seededUser)
	page, err := browser.Visit(ctx, m[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.Body, "fakeauth") || page.URL.Path != "/connections/fakeauth/callback" {
		t.Fatalf("connect ended on %s: %.200s", page.URL, page.Body)
	}

	waitForTool(t, cs, "fakeauth__whoami")
	first, isErr := call(t, cs, "fakeauth__whoami", nil)
	if isErr || !strings.HasPrefix(first, "upstream-user-") {
		t.Fatalf("after connecting: %q (isError=%v)", first, isErr)
	}

	// Disconnecting brings the connect link back.
	if _, err := browser.Post(ctx, base(t)+"/connections/fakeauth/disconnect", url.Values{}); err != nil {
		t.Fatal(err)
	}
	// The user's tools give way to the connect placeholder again.
	waitForTool(t, cs, "fakeauth__toolkeep_connect")
	if out, isErr := call(t, cs, "fakeauth__toolkeep_connect", nil); !isErr || !connectLink.MatchString(out) {
		t.Errorf("after disconnecting: %q (isError=%v)", out, isErr)
	}

	// Reconnecting yields a fresh upstream identity.
	if _, err := browser.Visit(ctx, m[1]); err != nil {
		t.Fatal(err)
	}
	waitForTool(t, cs, "fakeauth__whoami")
	second, isErr := call(t, cs, "fakeauth__whoami", nil)
	if isErr || second == first || !strings.HasPrefix(second, "upstream-user-") {
		t.Errorf("after reconnecting: %q (first was %q)", second, first)
	}
}

func TestUpstreamRevocationAsksToReconnect(t *testing.T) {
	ctx := context.Background()
	cs := connect(t)
	browser := oauthflow.NewBrowser(seededUser)
	if _, err := browser.Visit(ctx, base(t)+"/connections/fakeauth/connect"); err != nil {
		t.Fatal(err)
	}
	waitForTool(t, cs, "fakeauth__whoami")
	if _, isErr := call(t, cs, "fakeauth__whoami", nil); isErr {
		t.Fatal("connected call failed")
	}
	// The user revokes access at the provider; the gateway must notice and ask again.
	resp, err := http.Post("http://fakeupstream:9000/revoke-all", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if out, isErr := call(t, cs, "fakeauth__whoami", nil); !isErr || !connectLink.MatchString(out) {
		t.Errorf("after upstream revocation: %q (isError=%v)", out, isErr)
	}
}

func TestPersonalAPIKey(t *testing.T) {
	ctx := context.Background()
	cs := connect(t)
	browser := oauthflow.NewBrowser(seededUser)
	if _, err := browser.Visit(ctx, base(t)+"/connections"); err != nil {
		t.Fatal(err)
	}
	page, err := browser.Post(ctx, base(t)+"/connections/fakekey/headers", url.Values{"X-Api-Key": {"dummy-key-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.Body, "fakekey") {
		t.Fatalf("settings page after saving: %.200s", page.Body)
	}
	waitForTool(t, cs, "fakekey__whoami")
	if out, isErr := call(t, cs, "fakekey__whoami", nil); isErr || out != "key:dummy-key-1" {
		t.Errorf("with key: %q (isError=%v)", out, isErr)
	}
	// JSON input replaces the value.
	if _, err := browser.Post(ctx, base(t)+"/connections/fakekey/headers", url.Values{"json": {`{"X-Api-Key":"dummy-key-2"}`}}); err != nil {
		t.Fatal(err)
	}
	if out, _ := call(t, cs, "fakekey__whoami", nil); out != "key:dummy-key-2" {
		t.Errorf("after JSON update: %q", out)
	}
	// Headers outside the configured fields are never forwarded.
	if _, err := browser.Post(ctx, base(t)+"/connections/fakekey/headers", url.Values{"json": {`{"X-Api-Key":"k","Host":"evil"}`}}); err != nil {
		t.Fatal(err)
	}
	if out, _ := call(t, cs, "fakekey__whoami", nil); out != "key:k" {
		t.Errorf("after extra header: %q", out)
	}
}

// TestPerUserToolListsStayPrivate checks that the tools a user's own upstream account
// lists are shown to that user only; colleagues see the connect placeholder until they
// connect their own account.
func TestPerUserToolListsStayPrivate(t *testing.T) {
	ctx := context.Background()
	mine := connect(t)
	browser := oauthflow.NewBrowser(seededUser)
	if _, err := browser.Visit(ctx, base(t)+"/connections/fakekey/connect"); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Post(ctx, base(t)+"/connections/fakekey/headers", url.Values{"X-Api-Key": {"private-key"}}); err != nil {
		t.Fatal(err)
	}
	waitForTool(t, mine, "fakekey__whoami")

	theirs, err := connectAs(t, otherUser)
	if err != nil {
		t.Fatal(err)
	}
	res, err := theirs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if slices.Contains(names, "fakekey__whoami") || !slices.Contains(names, "fakekey__toolkeep_connect") {
		t.Errorf("another user sees %v; want only the connect placeholder for fakekey", names)
	}
	if out, isErr := call(t, theirs, "fakekey__toolkeep_connect", nil); !isErr || !connectLink.MatchString(out) {
		t.Errorf("placeholder for the other user: %q", out)
	}
}

// TestAdminGrantsNewServer drives the admin API as an SSO-signed administrator:
// register a server, make a tool set of one of its tools, tick the matrix cell for a
// group, and check that a member of the group sees the tool.
func TestAdminGrantsNewServer(t *testing.T) {
	ctx := context.Background()
	admin := oauthflow.NewBrowser(adminUser)
	if _, err := admin.Visit(ctx, base(t)+"/account"); err != nil {
		t.Fatal(err)
	}
	api := base(t) + "/api/admin"
	do := func(method, path string, body, out any) int {
		t.Helper()
		code, err := admin.JSON(ctx, method, api+path, body, out)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	if code := do("POST", "/servers", map[string]any{
		"name": "fake2", "url": "http://fakeupstream:9000/mcp",
		"secrets": map[string]any{"headers": map[string]string{"Authorization": "Bearer dev-dummy-token"}},
	}, nil); code != http.StatusOK {
		t.Fatalf("register server: %d", code)
	}
	t.Cleanup(func() { do("DELETE", "/servers/fake2", nil, nil) })

	var ts struct{ ID string }
	if code := do("POST", "/toolsets", map[string]any{"name": "fake2-echo", "items": []string{"fake2/echo"}}, &ts); code != http.StatusOK {
		t.Fatalf("create tool set: %d", code)
	}
	t.Cleanup(func() { do("DELETE", "/toolsets/"+ts.ID, nil, nil) })

	var toolsets []struct {
		ID       string
		Name     string
		PolicyID string `json:"policyId"`
	}
	do("GET", "/toolsets", nil, &toolsets)
	var groups []struct{ ID, Name string }
	do("GET", "/groups", nil, &groups)
	var policyID, groupID string
	for _, x := range toolsets {
		if x.Name == "fake2-echo" {
			policyID = x.PolicyID
		}
	}
	for _, g := range groups {
		if g.Name == "limited" {
			groupID = g.ID
		}
	}
	if code := do("PUT", "/attachments", map[string]any{
		"policyId": policyID, "principalType": "group", "principalId": groupID, "attached": true,
	}, nil); code != http.StatusNoContent {
		t.Fatalf("tick matrix cell: %d", code)
	}

	cs, err := connectAs(t, limitedUser)
	if err != nil {
		t.Fatal(err)
	}
	waitForTool(t, cs, "fake2__echo")
	if out, isErr := call(t, cs, "fake2__echo", map[string]any{"text": "via admin"}); isErr || out != "via admin" {
		t.Errorf("new tool: %q (isError=%v)", out, isErr)
	}

	// A plain user cannot reach the admin API.
	plain := oauthflow.NewBrowser(seededUser)
	if _, err := plain.Visit(ctx, base(t)+"/account"); err != nil {
		t.Fatal(err)
	}
	if code, _ := plain.JSON(ctx, "GET", api+"/servers", nil, nil); code != http.StatusForbidden {
		t.Errorf("plain user on the admin API: %d", code)
	}
}

// bearer adds a fixed Authorization header, as a client configured with a personal
// access token does.
type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func connectWithToken(t *testing.T, token string) (*mcp.ClientSession, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	transport := &mcp.StreamableClientTransport{Endpoint: gatewayURL(t), HTTPClient: &http.Client{Transport: bearer(token)}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "toolkeep-e2e-token", Version: "test"}, nil).Connect(ctx, transport, nil)
	if err == nil {
		t.Cleanup(func() { cs.Close() })
	}
	return cs, err
}

// TestPersonalAccessToken has an administrator issue a token for a user, connects with
// only the MCP URL and the token, as that user would, and checks that revoking it locks
// the client out.
func TestPersonalAccessToken(t *testing.T) {
	ctx := context.Background()
	admin := oauthflow.NewBrowser(adminUser) // AdministratorAccess, but not root
	if _, err := admin.Visit(ctx, base(t)+"/account"); err != nil {
		t.Fatal(err)
	}
	api := base(t) + "/api/admin"
	do := func(method, path string, body, out any) int {
		t.Helper()
		code, err := admin.JSON(ctx, method, api+path, body, out)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	var users []struct{ ID, Email string }
	do("GET", "/users", nil, &users)
	ids := map[string]string{}
	for _, u := range users {
		ids[u.Email] = u.ID
	}

	var issued struct {
		Token  string `json:"token"`
		MCPURL string `json:"mcpUrl"`
		Info   struct{ ID string }
	}
	if code := do("POST", "/users/"+ids[limitedUser]+"/tokens", map[string]any{"name": "e2e", "days": 7}, &issued); code != http.StatusOK ||
		!strings.HasPrefix(issued.Token, "tkp_") || !strings.HasSuffix(issued.MCPURL, "/mcp") {
		t.Fatalf("issue: %d %+v", code, issued)
	}
	revoke := func() int { return do("DELETE", "/users/"+ids[limitedUser]+"/tokens/"+issued.Info.ID, nil, nil) }
	t.Cleanup(func() { revoke() })

	cs, err := connectWithToken(t, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	// The token carries its user's access: limitedUser may use fake/echo only.
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Contains(names, "fake__echo") || slices.Contains(names, "fake__add") {
		t.Errorf("tools with the token: %v", names)
	}
	if out, isErr := call(t, cs, "fake__echo", map[string]any{"text": "via token"}); isErr || out != "via token" {
		t.Errorf("call with the token: %q (isError=%v)", out, isErr)
	}

	// An administrator may issue a token for themselves (only root may issue one for
	// another administrator), and plain users may not issue any.
	var own struct{ Info struct{ ID string } }
	if code := do("POST", "/users/"+ids[adminUser]+"/tokens", map[string]any{"name": "e2e-own", "days": 7}, &own); code != http.StatusOK {
		t.Errorf("administrator issuing for themselves: %d", code)
	} else if code := do("DELETE", "/users/"+ids[adminUser]+"/tokens/"+own.Info.ID, nil, nil); code != http.StatusNoContent {
		t.Errorf("revoking their own token: %d", code)
	}
	plain := oauthflow.NewBrowser(seededUser)
	if _, err := plain.Visit(ctx, base(t)+"/account"); err != nil {
		t.Fatal(err)
	}
	if code, _ := plain.JSON(ctx, "POST", api+"/users/"+ids[seededUser]+"/tokens", map[string]any{"name": "x", "days": 7}, nil); code != http.StatusForbidden {
		t.Errorf("plain user issuing a token: %d", code)
	}

	if code := revoke(); code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	if _, err := cs.ListTools(ctx, nil); err == nil {
		t.Error("the open session still works after the token was revoked")
	}
	if _, err := connectWithToken(t, issued.Token); err == nil {
		t.Error("a revoked token connected")
	}
}
