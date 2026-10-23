package skills

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	jsonrpcDecode = jsonrpc.DecodeMessage
	jsonrpcEncode = jsonrpc.EncodeMessage
)

func mustNotification(t *testing.T, method string) jsonrpc.Message {
	t.Helper()
	m, err := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","method":"` + method + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const reviewSkill = "---\nname: code-review\ndescription: Review code using the team's checklist.\nlicense: Apache-2.0\n---\n\n# Code review\n"

func TestLoadValidatesSkills(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "code-review/SKILL.md", reviewSkill)
	write(t, dir, "code-review/references/checklist.md", "# Checklist\n")
	write(t, dir, "code-review/.hidden", "secret")
	write(t, dir, "wrong-name/SKILL.md", "---\nname: other\ndescription: x\n---\n")
	write(t, dir, "no-description/SKILL.md", "---\nname: no-description\n---\n")
	write(t, dir, "no-frontmatter/SKILL.md", "# just text\n")
	write(t, dir, "Bad_Name/SKILL.md", "---\nname: Bad_Name\ndescription: x\n---\n")
	write(t, dir, "not-json/SKILL.md", "---\nname: not-json\ndescription: x\nscore: .nan\n---\n")
	write(t, dir, "odd-file/SKILL.md", "---\nname: odd-file\ndescription: x\n---\n")
	write(t, dir, "odd-file/a#b.md", "x")
	// A link must not expose files outside the skill.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("outside"), 0o644)
	_ = os.Symlink(outside, filepath.Join(dir, "code-review", "link.txt"))

	c := New(dir, discard)
	if err := c.Reload(); err != nil {
		t.Fatal(err)
	}
	all := c.All()
	if len(all) != 1 || all[0].Name != "code-review" {
		t.Fatalf("skills = %v", all)
	}
	s := all[0]
	var paths []string
	for _, f := range s.Files {
		paths = append(paths, f.Path)
	}
	if len(paths) != 2 || paths[0] != "SKILL.md" || paths[1] != "references/checklist.md" {
		t.Errorf("files = %v", paths)
	}
	if s.Frontmatter["license"] != "Apache-2.0" || s.Description() == "" {
		t.Errorf("frontmatter = %v", s.Frontmatter)
	}
	sum := sha256.Sum256([]byte(reviewSkill))
	if s.Files[0].Digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("digest = %s", s.Files[0].Digest)
	}
}

func TestSplitURI(t *testing.T) {
	for uri, ok := range map[string]bool{
		"skill://code-review/SKILL.md":              true,
		"skill://code-review/references/a.md":       true,
		"skill://code-review/../other/SKILL.md":     false,
		"skill://code-review/references/../../x.md": false,
		"skill://code-review/":                      false,
		"file:///etc/passwd":                        false,
	} {
		if _, file, got := SplitURI(uri); got != ok {
			t.Errorf("SplitURI(%q) = %v (file %q), want %v", uri, got, file, ok)
		}
	}
}

// The extension end to end over an in-memory MCP connection: only allowed skills are
// listed, gettable and readable.
func TestServeOverMCP(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "code-review/SKILL.md", reviewSkill)
	write(t, dir, "code-review/references/checklist.md", "# Checklist\n")
	write(t, dir, "secret-plan/SKILL.md", "---\nname: secret-plan\ndescription: Not for you.\n---\n")
	c := New(dir, discard)
	if err := c.Reload(); err != nil {
		t.Fatal(err)
	}

	caps := &mcp.ServerCapabilities{}
	Capabilities(caps)
	srv := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "t"}, &mcp.ServerOptions{Capabilities: caps})
	var reads []string
	if err := Install(srv, c, func(name string) bool { return name == "code-review" }, func(uri string) { reads = append(reads, uri) }); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	conn, err := ct.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	call := func(id int, method string, params any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		msg, err := jsonrpcDecode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Write(ctx, msg); err != nil {
			t.Fatal(err)
		}
		resp, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := jsonrpcEncode(resp)
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		return m
	}
	init := call(1, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "c", "version": "1"}})
	ext, _ := init["result"].(map[string]any)["capabilities"].(map[string]any)["extensions"].(map[string]any)
	if _, ok := ext[Extension]; !ok {
		t.Fatalf("extension not declared: %v", init)
	}
	_ = conn.Write(ctx, mustNotification(t, "notifications/initialized"))

	list := call(2, "skills/list", map[string]any{})
	skills, _ := list["result"].(map[string]any)["skills"].([]any)
	if len(skills) != 1 {
		t.Fatalf("skills/list = %v", list)
	}
	entry := skills[0].(map[string]any)
	if entry["uri"] != "skill://code-review/SKILL.md" || len(entry["resources"].([]any)) != 2 {
		t.Errorf("entry = %v", entry)
	}
	if list["result"].(map[string]any)["resultType"] != "complete" {
		t.Errorf("resultType missing: %v", list)
	}
	if got := call(3, "skills/get", map[string]any{"uri": "skill://secret-plan/SKILL.md"}); got["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("forbidden skill: %v", got)
	}
	read := call(4, "resources/read", map[string]any{"uri": "skill://code-review/references/checklist.md"})
	contents, _ := read["result"].(map[string]any)["contents"].([]any)
	if len(contents) != 1 || contents[0].(map[string]any)["text"] != "# Checklist\n" {
		t.Errorf("read = %v", read)
	}
	if got := call(5, "resources/read", map[string]any{"uri": "skill://secret-plan/SKILL.md"}); got["error"] == nil {
		t.Errorf("read a forbidden skill: %v", got)
	}
	if len(reads) != 1 {
		t.Errorf("reads = %v", reads)
	}
}

func TestSizeLimitsAndEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "big/SKILL.md", "---\nname: big\ndescription: x\n---\n")
	f, _ := os.Create(filepath.Join(dir, "big", "huge.bin"))
	_ = f.Truncate(maxBytes + 1)
	f.Close()
	write(t, dir, "empty/SKILL.md", "---\nname: empty\ndescription: x\n---\n")
	write(t, dir, "empty/blank.txt", "")
	c := New(dir, discard)
	if err := c.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("big"); ok {
		t.Error("oversized skill loaded")
	}
	s, ok := c.Get("empty")
	if !ok {
		t.Fatal("skill with an empty file not loaded")
	}
	blank, _ := s.File("blank.txt")
	raw, _ := json.Marshal(contents(s.URI("blank.txt"), blank))
	if !strings.Contains(string(raw), `"blob":""`) {
		t.Errorf("empty file = %s", raw)
	}
}
