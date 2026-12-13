package access_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/mcpproxy"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
)

var ctx = context.Background()

func doc(statements string) json.RawMessage {
	return json.RawMessage(`{"statements":[` + statements + `]}`)
}

func setup(t *testing.T) (*store.Store, *access.Engine, map[string]store.User) {
	t.Helper()
	s := testdb.New(t)
	users := map[string]store.User{}
	for _, email := range []string{"ann@example.com", "ben@example.com", "cat@example.com"} {
		u, err := s.CreateUser(ctx, email, "")
		if err != nil {
			t.Fatal(err)
		}
		users[email] = u
	}
	cfg := store.AccessConfig{
		Groups: []store.GroupConfig{
			{Name: "marketing", Members: []string{"ann@example.com", "ben@example.com"}},
			{Name: "dev", Members: []string{"cat@example.com"}},
		},
		Toolsets: []store.ToolsetConfig{{Name: "ad-ops", Items: []string{"ads/*", "wiki/get_*"}}},
		Policies: []store.PolicyConfig{
			{Name: "AdOps", Document: doc(`{"effect":"Allow","actions":["mcp:CallTool"],"resources":["mgw:toolset/ad-ops"]}`)},
			{Name: "NoDeletes", Document: doc(`{"effect":"Deny","actions":["mcp:CallTool"],"resources":["mgw:tool/*/delete_*"]}`)},
			{Name: "Wiki", Document: doc(`{"effect":"Allow","actions":["mcp:*"],"resources":["mgw:server/wiki"]}`)},
		},
		Attachments: []store.AttachmentConfig{
			{Policy: "AdOps", Group: "marketing"},
			{Policy: "NoDeletes", Group: "marketing"},
			{Policy: "Wiki", Group: "dev"},
			{Policy: "Wiki", User: "ben@example.com"},
		},
	}
	if err := s.ApplyAccess(ctx, cfg, false); err != nil {
		t.Fatal(err)
	}
	e := access.NewEngine(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	return s, e, users
}

func TestEvaluation(t *testing.T) {
	_, e, u := setup(t)
	ann, ben, cat := u["ann@example.com"].ID, u["ben@example.com"].ID, u["cat@example.com"].ID
	tests := []struct {
		user, server, tool string
		want               bool
	}{
		{ann, "ads", "list_campaigns", true},   // via tool set
		{ann, "wiki", "get_page", true},        // via tool set pattern
		{ann, "wiki", "edit_page", false},      // not in the tool set
		{ann, "ads", "delete_campaign", false}, // explicit deny wins over the tool set
		{ben, "wiki", "edit_page", true},       // direct attachment adds to the group's rules
		{ben, "wiki", "delete_page", false},    // group deny still wins over the direct allow
		{cat, "wiki", "delete_page", true},     // dev has no deny
		{cat, "ads", "list_campaigns", false},  // default deny
		{"unknown-user", "wiki", "get_page", false},
	}
	for _, tt := range tests {
		if got := e.CanUseTool(tt.user, mcpproxy.Entry{Server: tt.server, Original: tt.tool}); got != tt.want {
			t.Errorf("CanUseTool(%s, %s/%s) = %v, want %v", tt.user, tt.server, tt.tool, got, tt.want)
		}
	}
	d := e.Explain(ann, access.ActionCallTool, access.ToolResource("ads", "delete_x"))
	if d.Allowed || len(d.DeniedBy) != 1 || d.DeniedBy[0] != "NoDeletes" || len(d.AllowedBy) != 1 {
		t.Errorf("explanation = %+v", d)
	}
}

func TestReloadNotifiesAndPrunes(t *testing.T) {
	s, e, u := setup(t)
	changed := 0
	e.OnChange(func() { changed++ })

	// Reloading without a change does nothing.
	if err := e.Reload(ctx); err != nil || changed != 0 {
		t.Fatalf("idle reload: changed=%d err=%v", changed, err)
	}

	// Pruning to just the dev group removes marketing's access.
	err := s.ApplyAccess(ctx, store.AccessConfig{
		Groups:      []store.GroupConfig{{Name: "dev", Members: []string{"cat@example.com"}}},
		Policies:    []store.PolicyConfig{{Name: "Wiki", Document: doc(`{"effect":"Allow","actions":["mcp:*"],"resources":["mgw:server/wiki"]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "Wiki", Group: "dev"}},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(ctx); err != nil || changed != 1 {
		t.Fatalf("reload after change: changed=%d err=%v", changed, err)
	}
	if e.CanUseTool(u["ann@example.com"].ID, mcpproxy.Entry{Server: "ads", Original: "x"}) {
		t.Error("pruned access survived")
	}
	if e.CanUseTool(u["ben@example.com"].ID, mcpproxy.Entry{Server: "wiki", Original: "x"}) {
		t.Error("pruned direct attachment survived")
	}
	if !e.CanUseTool(u["cat@example.com"].ID, mcpproxy.Entry{Server: "wiki", Original: "x"}) {
		t.Error("kept access lost")
	}

	exported, err := s.ExportAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Groups) != 1 || len(exported.Policies) != 1 || len(exported.Attachments) != 1 {
		t.Errorf("export after prune = %+v", exported)
	}
}

func TestApplyRejectsBadReferences(t *testing.T) {
	s, _, _ := setup(t)
	for name, cfg := range map[string]store.AccessConfig{
		"unknown member":  {Groups: []store.GroupConfig{{Name: "x", Members: []string{"nobody@example.com"}}}},
		"unknown policy":  {Attachments: []store.AttachmentConfig{{Policy: "Nope", Group: "dev"}}},
		"unknown group":   {Attachments: []store.AttachmentConfig{{Policy: "Wiki", Group: "nope"}}},
		"both principals": {Attachments: []store.AttachmentConfig{{Policy: "Wiki", Group: "dev", User: "ann@example.com"}}},
		"builtin":         {Policies: []store.PolicyConfig{{Name: "AdministratorAccess", Document: doc(`{"effect":"Deny","actions":["*"],"resources":["*"]}`)}}},
	} {
		if err := s.ApplyAccess(ctx, cfg, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := s.ApplyAccess(ctx, store.AccessConfig{Policies: []store.PolicyConfig{{Name: "AllTools", Document: doc(`{"effect":"Allow","actions":["*"],"resources":["*"]}`)}}}, false); !errors.Is(err, store.ErrBuiltin) {
		t.Errorf("overwriting a built-in policy: %v", err)
	}
}

func TestBuiltinAllTools(t *testing.T) {
	s, e, u := setup(t)
	if err := s.ApplyAccess(ctx, store.AccessConfig{Attachments: []store.AttachmentConfig{{Policy: "AllTools", User: "cat@example.com"}}}, false); err != nil {
		t.Fatal(err)
	}
	_ = e.Reload(ctx)
	if !e.CanUseTool(u["cat@example.com"].ID, mcpproxy.Entry{Server: "ads", Original: "anything"}) {
		t.Error("AllTools did not grant every tool")
	}
}

func TestCanUseServer(t *testing.T) {
	_, e, u := setup(t)
	ann, cat := u["ann@example.com"].ID, u["cat@example.com"].ID
	tests := []struct {
		user, server string
		want         bool
	}{
		{ann, "ads", true},     // via the tool set's ads/*
		{ann, "wiki", true},    // the tool set names wiki/get_* only
		{ann, "github", false}, // nothing about github
		{cat, "wiki", true},    // mgw:server/wiki
		{cat, "wikis", false},  // must not match a server with a longer name
		{"nobody", "wiki", false},
	}
	for _, tt := range tests {
		if got := e.CanUseServer(tt.user, tt.server); got != tt.want {
			t.Errorf("CanUseServer(%s, %s) = %v, want %v", tt.user, tt.server, got, tt.want)
		}
	}
	// The connect placeholder follows CanUseServer.
	if !e.CanUseTool(ann, mcpproxy.Entry{Server: "wiki", Original: "toolkeep_connect"}) {
		t.Error("a user with some wiki tools cannot see the connect placeholder")
	}
}

func TestDenyOnWholeServerHidesPlaceholder(t *testing.T) {
	s, e, u := setup(t)
	err := s.ApplyAccess(ctx, store.AccessConfig{
		Policies:    []store.PolicyConfig{{Name: "NoWiki", Document: doc(`{"effect":"Deny","actions":["mcp:*"],"resources":["mgw:tool/wiki/*"]}`)}},
		Attachments: []store.AttachmentConfig{{Policy: "NoWiki", User: "cat@example.com"}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.Reload(ctx)
	if e.CanUseServer(u["cat@example.com"].ID, "wiki") {
		t.Error("a deny on every wiki tool still allows connecting to wiki")
	}
}

func TestToolsetsFromConfigGetManagedPolicies(t *testing.T) {
	s, _, _ := setup(t)
	managed := func() bool {
		d, err := s.LoadAccess(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range d.Policies {
			if p.Name == store.ToolsetPolicyName("ad-ops") {
				return p.Builtin
			}
		}
		return false
	}
	if !managed() {
		t.Fatal("a tool set from access as code has no managed policy")
	}
	exported, err := s.ExportAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Policies) != 3 {
		t.Errorf("export lists %d policies, want the 3 custom ones", len(exported.Policies))
	}

	// Pruning the tool set away takes its managed policy with it.
	if err := s.ApplyAccess(ctx, store.AccessConfig{}, true); err != nil {
		t.Fatal(err)
	}
	if managed() {
		t.Error("the managed policy of a pruned tool set survived")
	}
}

func TestGroupCoverage(t *testing.T) {
	s, e, _ := setup(t)
	d, err := s.LoadAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	group := map[string]string{}
	for _, g := range d.Groups {
		group[g.Name] = g.ID
	}
	policy := map[string]string{}
	for _, p := range d.Policies {
		policy[p.Name] = p.ID
	}
	items := []string{"ads/*", "wiki/get_*"}

	// marketing has the tool set through AdOps, but NoDeletes takes ads/delete_* away.
	c := e.GroupCoverage(group["marketing"], items, policy[store.ToolsetPolicyName("ad-ops")])
	if c.Full || len(c.Via) != 1 || c.Via[0] != "AdOps" || len(c.DeniedBy) != 1 || c.DeniedBy[0] != "NoDeletes" {
		t.Errorf("marketing: %+v", c)
	}
	// Leaving AdOps out as well leaves nothing.
	c = e.GroupCoverage(group["marketing"], []string{"wiki/get_*"}, policy["AdOps"])
	if c.Full || len(c.Via) != 0 {
		t.Errorf("marketing without AdOps: %+v", c)
	}
	// dev reaches the wiki items through Wiki but none of ads.
	c = e.GroupCoverage(group["dev"], items, "")
	if c.Full || len(c.Via) != 1 || c.Via[0] != "Wiki" {
		t.Errorf("dev: %+v", c)
	}
	c = e.GroupCoverage(group["dev"], []string{"wiki/get_*"}, "")
	if !c.Full {
		t.Errorf("dev, wiki only: %+v", c)
	}
	// A narrower Allow touches an item without covering it.
	c = e.GroupCoverage(group["dev"], []string{"wiki*"}, "")
	if c.Full || len(c.Via) != 1 {
		t.Errorf("dev, wider item: %+v", c)
	}
	if c := e.GroupCoverage(group["dev"], nil, ""); c.Full {
		t.Errorf("an empty tool set counts as covered: %+v", c)
	}
}
